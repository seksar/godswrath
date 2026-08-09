/*
 * minecraft_filter - XDP program protecting Minecraft Java Edition (TCP) 
 * and Bedrock Edition / RakNet (UDP) servers against L7 (D)DoS attacks.
 *
 * Enforces Zero-Trust state machines for both protocols:
 * - TCP (Java): Handshake -> Status/Ping or Login state transitions.
 * - UDP (Bedrock): Strict RakNet packet inspection, rate limiting, state tracking 
 *   (Open Connection Request 1 -> 2), and verified frame-set checks.
 */

#include <stddef.h>
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/in.h>
#include <linux/time.h>
#include <linux/errno.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#include "common.h"
#include "config.h"
#include "protocol.h"
#include "stats.h"

#ifndef IP_MF
#define IP_MF 0x2000 
#endif
#ifndef IP_OFFSET
#define IP_OFFSET 0x1FFF 
#endif

/* ------------------------------------------------------------------------
 * Connection tracking of unverified connections and blacklist
 * --------------------------------------------------------------------- */
#if IP_BLACKLIST
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65535);
    __type(key, __u32);    // ipv4 address
    __type(value, __u8);   // 1 = blacklisted
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} ip_blacklist SEC(".maps");
#endif

struct
{
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 16384);          
    __type(key, struct ipv4_flow_key);   
    __type(value, struct initial_state); 
} conntrack_map SEC(".maps");

/* ------------------------------------------------------------------------
 * Verified connections (players)
 * --------------------------------------------------------------------- */

struct player_entry
{
    struct bpf_timer timer; 
    __u64 packets;          
    __u64 last_packets;     
};
_Static_assert(sizeof(struct player_entry) == 32, "player_entry size mismatch!");

struct
{
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65535);         
    __type(key, struct ipv4_flow_key);  
    __type(value, struct player_entry); 
} player_connection_map SEC(".maps");

static __s32 player_connection_idle_check(void *map, struct ipv4_flow_key *key, struct player_entry *entry)
{
    const __u64 packets = entry->packets;
    if (packets == entry->last_packets)
    {
        bpf_map_delete_elem(map, key);
        return 0;
    }
    entry->last_packets = packets;
    bpf_timer_start(&entry->timer, PLAYER_IDLE_NS, 0);
    return 0;
}

/* ------------------------------------------------------------------------
 * Per-ip connection throttle (LRU Hash to resist UDP spoofing map exhaustion)
 * --------------------------------------------------------------------- */

struct throttle_entry
{
    struct bpf_timer timer; 
    __u32 hits;             
    __u32 pad;
};
_Static_assert(sizeof(struct throttle_entry) == 24, "throttle_entry size mismatch!");

struct
{
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65535);           
    __type(key, __u32);                   
    __type(value, struct throttle_entry); 
} connection_throttle SEC(".maps");

#define THROTTLE_BACKOFF_NS (100ULL * 1000000ULL)

struct
{
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64); 
} throttle_insert_backoff SEC(".maps");

static __s32 throttle_window_expired(void *map, __u32 *key, struct throttle_entry *entry)
{
    if (__sync_lock_test_and_set(&entry->hits, 0) == 0)
    {
        bpf_map_delete_elem(map, key);
        return 0;
    }
    bpf_timer_start(&entry->timer, HIT_COUNT_RESET_NS, 0);
    return 0;
}

/* ------------------------------------------------------------------------
 * Statistics 
 * --------------------------------------------------------------------- */

struct
{
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct statistics);
} stats_map SEC(".maps");

/* ------------------------------------------------------------------------
 * Helpers
 * --------------------------------------------------------------------- */

static __always_inline __u8 detect_tcp_bypass(const struct tcphdr *tcp)
{
    if ((!tcp->syn && !tcp->ack && !tcp->fin && !tcp->rst) || 
        (tcp->syn && tcp->ack) ||                             
        (tcp->syn && (tcp->fin || tcp->rst)) ||               
        tcp->urg)                                             
    {
        return 1;
    }
    return 0;
}

static __always_inline __u32 switch_to_verified(const __u64 raw_packet_len, struct statistics *stats_ptr, const struct ipv4_flow_key *flow_key)
{
    bpf_map_delete_elem(&conntrack_map, flow_key);
    const struct player_entry fresh = {.packets = 1, .last_packets = 0};
    if (bpf_map_update_elem(&player_connection_map, flow_key, &fresh, BPF_NOEXIST) < 0)
    {
        goto drop;
    }
    struct player_entry *entry = bpf_map_lookup_elem(&player_connection_map, flow_key);
    if (!entry)
    {
        goto drop;
    }
    if (bpf_timer_init(&entry->timer, &player_connection_map, CLOCK_MONOTONIC) < 0 ||
        bpf_timer_set_callback(&entry->timer, player_connection_idle_check) < 0 ||
        bpf_timer_start(&entry->timer, PLAYER_IDLE_NS, 0) < 0)
    {
        bpf_map_delete_elem(&player_connection_map, flow_key);
        goto drop;
    }
    count_stats(stats_ptr, VERIFIED, 1);
    return XDP_PASS;
drop:
    count_stats(stats_ptr, DROPPED_BYTES, raw_packet_len);
    count_stats(stats_ptr, DROP_CONNECTION | DROPPED_PACKET, 1);
    return XDP_DROP;
}

/* ------------------------------------------------------------------------
 * XDP entry point
 * --------------------------------------------------------------------- */

SEC("xdp")
__s32 minecraft_filter(struct xdp_md *ctx)
{
    const void *data = (const void *)(long)ctx->data;
    const void *data_end = (const void *)(long)ctx->data_end;

    const struct ethhdr *eth = data;
    if ((const void *)(eth + 1) > data_end)
    {
        return XDP_DROP;
    }

    if (eth->h_proto != bpf_htons(ETH_P_IP))
    {
        return XDP_PASS;
    }

    const struct iphdr *ip = data + sizeof(struct ethhdr);
    if ((const void *)(ip + 1) > data_end || ip->ihl < 5)
    {
        return XDP_DROP;
    }

    // Drop fragmented IP packets directly
    if (ip->frag_off & bpf_htons(IP_OFFSET | IP_MF))
    {
        return XDP_DROP;
    }

    const __u64 raw_packet_len = (__u64)(data_end - data);

    struct statistics *stats_ptr = NULL;
    if (PROMETHEUS)
    {
        __u32 key = 0;
        stats_ptr = bpf_map_lookup_elem(&stats_map, &key);
        if (!stats_ptr)
        {
            return XDP_DROP;
        }
    }

#if IP_BLACKLIST
    const __u32 src_ip_check = ip->saddr;
    const __u8 *blacklisted = bpf_map_lookup_elem(&ip_blacklist, &src_ip_check);
    if (blacklisted)
    {
        //count_stats(stats_ptr, BLACKLIST_HIT, 1);
        count_stats(stats_ptr, DROPPED_BYTES, raw_packet_len);
        count_stats(stats_ptr, DROPPED_PACKET, 1);
        return XDP_DROP;
    }
#endif

    /* ====================================================================
     * RAKNET / BEDROCK UDP ZERO-TRUST FILTERING
     * ==================================================================== */
    if (ip->protocol == IPPROTO_UDP && BEDROCK_ENABLED)
    {
        const struct udphdr *udp = (const void *)ip + (ip->ihl * 4);
        if ((const void *)(udp + 1) > data_end)
        {
            return XDP_DROP;
        }

        const __u16 dest_port = bpf_ntohs(udp->dest);
        if (dest_port < BEDROCK_START_PORT || dest_port > BEDROCK_END_PORT)
        {
            return XDP_PASS;
        }

        const __u16 udp_len = bpf_ntohs(udp->len);
        
        // ZERO-TRUST RULE 1: Drop empty or truncated UDP packets
        if (udp_len <= sizeof(struct udphdr))
        {
            goto drop;
        }

        const __u8 *udp_payload = (const __u8 *)(udp + 1);
		// eBPF needs explicit proof that the 1st byte of the payload is inside the packet because its ass
		if (udp_payload + 1 > (const __u8 *)data_end) 
        {
            goto drop;
        }
        const __u8 *udp_payload_end = (const __u8 *)udp + udp_len;
        if (udp_payload_end > (const __u8 *)data_end || udp_payload >= udp_payload_end)
        {
            goto drop;
        }

        const __u32 src_ip = ip->saddr;
        const struct ipv4_flow_key flow_key = gen_ipv4_flow_key(src_ip, ip->daddr, udp->source, udp->dest, IPPROTO_UDP);
        const __u8 packet_id = udp_payload[0];

        // ZERO-TRUST RULE 2: Verify packet payload type before passing established player traffic
        struct player_entry *player = bpf_map_lookup_elem(&player_connection_map, &flow_key);
        if (player)
        {
            if (inspect_raknet_frame_set(udp_payload, udp_payload_end, data_end))
            {
                player->packets++;
                return XDP_PASS;
            }
            goto drop; // Block verified IPs sending non-RakNet payloads
        }

        // Apply rate limiter / connection throttle to unverified flows
        if (HIT_COUNT)
        {
            struct throttle_entry *entry = bpf_map_lookup_elem(&connection_throttle, &src_ip);
            if (entry)
            {
                if (entry->hits >= HIT_COUNT)
                {
                    goto drop;
                }
                __sync_fetch_and_add(&entry->hits, 1);
            }
            else
            {
                __u32 zero = 0;
                __u64 *backoff = bpf_map_lookup_elem(&throttle_insert_backoff, &zero);
                if (!backoff)
                {
                    goto drop;
                }
                const __u64 now = bpf_ktime_get_ns();
                if (now < *backoff)
                {
                    goto drop;
                }
                const struct throttle_entry fresh = {.hits = 1, .pad = 0};
                const long err = bpf_map_update_elem(&connection_throttle, &src_ip, &fresh, BPF_NOEXIST);
                if (err < 0)
                {
                    if (err != -EEXIST)
                    {
                        *backoff = now + THROTTLE_BACKOFF_NS;
                    }
                    goto drop;
                }
                entry = bpf_map_lookup_elem(&connection_throttle, &src_ip);
                if (!entry)
                {
                    goto drop;
                }
                if (bpf_timer_init(&entry->timer, &connection_throttle, CLOCK_MONOTONIC) < 0 ||
                    bpf_timer_set_callback(&entry->timer, throttle_window_expired) < 0 ||
                    bpf_timer_start(&entry->timer, HIT_COUNT_RESET_NS, 0) < 0)
                {
                    bpf_map_delete_elem(&connection_throttle, &src_ip);
                    goto drop;
                }
            }
        }

        // ZERO-TRUST RULE 3: Strict RakNet protocol state verification

        // 1. Unconnected Ping (0x01 or 0x02)
        if (packet_id == RAKNET_ID_UNCONNECTED_PING || packet_id == RAKNET_ID_UNCONNECTED_PING_OPEN_CONNECTIONS)
        {
            if (!inspect_raknet_unconnected_ping(udp_payload, udp_payload_end, data_end))
                goto drop;
            return XDP_PASS;
        }

        // 2. Open Connection Request 1 (0x05)
        if (packet_id == RAKNET_ID_OPEN_CONNECTION_REQUEST_1)
        {
            if (!inspect_raknet_open_conn_req_1(udp_payload, udp_payload_end, data_end))
                goto drop;

            const struct initial_state new_state = gen_initial_state(AWAIT_RAKNET_REQ2, 0, 0);
            if (bpf_map_update_elem(&conntrack_map, &flow_key, &new_state, BPF_ANY) < 0)
            {
                goto drop;
            }
            return XDP_PASS;
        }

        // 3. Open Connection Request 2 (0x07)
        if (packet_id == RAKNET_ID_OPEN_CONNECTION_REQUEST_2)
        {
            if (!inspect_raknet_open_conn_req_2(udp_payload, udp_payload_end, data_end))
                goto drop;

            // Enforce sequential handshake (Req 1 must precede Req 2)
            struct initial_state *state = bpf_map_lookup_elem(&conntrack_map, &flow_key);
            if (!state || state->state != AWAIT_RAKNET_REQ2)
            {
                goto drop;
            }

            return switch_to_verified(raw_packet_len, stats_ptr, &flow_key);
        }

        // 4. Initial Frame Sets/ACK/NACK before player connection map promotion completes
        if (inspect_raknet_frame_set(udp_payload, udp_payload_end, data_end))
        {
            return XDP_PASS;
        }

        goto drop;
    }

    /* ====================================================================
     * MINECRAFT JAVA TCP FILTERING
     * ==================================================================== */
    if (ip->protocol != IPPROTO_TCP)
    {
        return XDP_PASS;
    }

    const struct tcphdr *tcp = (const void *)ip + (ip->ihl * 4);
    if ((const void *)(tcp + 1) > data_end)
    {
        return XDP_DROP;
    }

    const __u16 dest_port = bpf_ntohs(tcp->dest);
    if (dest_port < START_PORT || dest_port > END_PORT)
    {
        return XDP_PASS;
    }

    if (tcp->doff < 5)
    {
        return XDP_DROP;
    }

    const __u32 tcp_hdr_len = tcp->doff * 4;
    if ((const void *)tcp + tcp_hdr_len > data_end)
    {
        return XDP_DROP;
    }

    count_stats(stats_ptr, INCOMING_BYTES, raw_packet_len);

    const __u16 ip_tot_len = bpf_ntohs(ip->tot_len);
    const __u32 headers_len = (ip->ihl * 4) + tcp_hdr_len;

    if (ip_tot_len < headers_len || detect_tcp_bypass(tcp))
    {
        count_stats(stats_ptr, TCP_BYPASS, 1);
        goto drop;
    }

    const __u32 src_ip = ip->saddr;
    const struct ipv4_flow_key flow_key = gen_ipv4_flow_key(src_ip, ip->daddr, tcp->source, tcp->dest, IPPROTO_TCP);

    if (tcp->syn)
    {
        count_stats(stats_ptr, SYN_RECEIVE, 1);

        if (ip_tot_len > headers_len)
        {
            count_stats(stats_ptr, TCP_BYPASS, 1);
            goto drop;
        }

        if (HIT_COUNT)
        {
            struct throttle_entry *entry = bpf_map_lookup_elem(&connection_throttle, &src_ip);
            if (entry)
            {
                if (entry->hits >= HIT_COUNT)
                {
                    goto drop;
                }
                __sync_fetch_and_add(&entry->hits, 1);
            }
            else
            {
                __u32 zero = 0;
                __u64 *backoff = bpf_map_lookup_elem(&throttle_insert_backoff, &zero);
                if (!backoff)
                {
                    goto drop;
                }
                const __u64 now = bpf_ktime_get_ns();
                if (now < *backoff)
                {
                    goto drop;
                }
                const struct throttle_entry fresh = {.hits = 1, .pad = 0};
                const long err = bpf_map_update_elem(&connection_throttle, &src_ip, &fresh, BPF_NOEXIST);
                if (err < 0)
                {
                    if (err != -EEXIST)
                    {
                        *backoff = now + THROTTLE_BACKOFF_NS;
                    }
                    goto drop;
                }
                entry = bpf_map_lookup_elem(&connection_throttle, &src_ip);
                if (!entry)
                {
                    goto drop;
                }
                if (bpf_timer_init(&entry->timer, &connection_throttle, CLOCK_MONOTONIC) < 0 ||
                    bpf_timer_set_callback(&entry->timer, throttle_window_expired) < 0 ||
                    bpf_timer_start(&entry->timer, HIT_COUNT_RESET_NS, 0) < 0)
                {
                    bpf_map_delete_elem(&connection_throttle, &src_ip);
                    goto drop;
                }
            }
        }

        const struct initial_state new_state = gen_initial_state(AWAIT_ACK, 0, bpf_ntohl(tcp->seq) + 1);
        if (bpf_map_update_elem(&conntrack_map, &flow_key, &new_state, BPF_ANY) < 0)
        {
            goto drop;
        }

        return XDP_PASS;
    }

    struct player_entry *player = bpf_map_lookup_elem(&player_connection_map, &flow_key);
    if (player)
    {
        player->packets++;
        return XDP_PASS;
    }

    struct initial_state *initial_state = bpf_map_lookup_elem(&conntrack_map, &flow_key);
    if (!initial_state)
    {
        goto drop; 
    }

    // Fast-path teardown
    if (tcp->rst || tcp->fin)
    {
        bpf_map_delete_elem(&conntrack_map, &flow_key);
        return XDP_PASS; 
    }

    const __u8 *tcp_payload = (const __u8 *)tcp + tcp_hdr_len;
    const __u16 tcp_payload_len = ip_tot_len - headers_len;
    const __u8 *tcp_payload_end = tcp_payload + tcp_payload_len;

    if (tcp_payload_end > (const __u8 *)data_end)
    {
        goto drop;
    }

    __u32 state = initial_state->state;
    if (state == AWAIT_ACK)
    {
        if (!tcp->ack || initial_state->expected_sequence != bpf_ntohl(tcp->seq))
        {
            goto drop;
        }

        initial_state->state = state = AWAIT_MC_HANDSHAKE;

        if (tcp_payload >= tcp_payload_end)
        {
            goto drop;
        }
    }

    if (tcp_payload < tcp_payload_end)
    {
        if (!tcp->ack)
        {
            goto drop_connection;
        }

        if (initial_state->expected_sequence != bpf_ntohl(tcp->seq))
        {
            if (++initial_state->fails > MAX_OUT_OF_ORDER)
            {
                goto drop_connection;
            }
            goto drop;
        }

        if (state == AWAIT_MC_HANDSHAKE)
        {
            const __s32 next_state = inspect_handshake(tcp_payload, tcp_payload_end, data_end, &initial_state->protocol, &tcp_payload);
            if (!next_state)
            {
                goto drop;
            }
            if (next_state == RECEIVED_LEGACY_PING)
            {
                goto drop_connection;
            }
            if (next_state == DIRECT_READ_STATUS_REQUEST)
            {
                goto read_status;
            }
            if (next_state == DIRECT_READ_LOGIN)
            {
                goto read_login;
            }
            initial_state->state = next_state;
            goto update_state;
        }
        if (state == AWAIT_STATUS_REQUEST)
        read_status:
        {
            if (!inspect_status_request(tcp_payload, tcp_payload_end, data_end))
            {
                goto drop;
            }
            initial_state->state = AWAIT_PING;
            goto update_state;
        }
        if (state == AWAIT_PING)
        {
            if (!inspect_ping_request(tcp_payload, tcp_payload_end, data_end))
            {
                goto drop;
            }
            initial_state->state = PING_COMPLETE;
            goto update_state;
        }
        if (state == AWAIT_LOGIN)
        read_login:
        {
            if (!inspect_login_packet(tcp_payload, tcp_payload_end, data_end, initial_state->protocol))
            {
                goto drop;
            }
            return switch_to_verified(raw_packet_len, stats_ptr, &flow_key);
        }
        if (state == PING_COMPLETE)
        {
            goto drop_connection;
        }
    }
    else if (state == AWAIT_MC_HANDSHAKE)
    {
        goto drop;
    }

    return XDP_PASS;

drop_connection:
    count_stats(stats_ptr, DROP_CONNECTION, 1);
    bpf_map_delete_elem(&conntrack_map, &flow_key);
drop:
    count_stats(stats_ptr, DROPPED_PACKET, 1);
    count_stats(stats_ptr, DROPPED_BYTES, raw_packet_len);
    return XDP_DROP;
update_state:
    initial_state->expected_sequence += tcp_payload_len;
    count_stats(stats_ptr, STATE_SWITCH, 1);
    return XDP_PASS;
}

char _license[] SEC("license") = "Dual BSD/GPL";