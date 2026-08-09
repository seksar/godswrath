use anyhow::{Context, Result, bail};
use log::LevelFilter;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::Path;

/// Default configuration file written on first run, with documentation for
/// every option. Mirrors [`Config::default`].
pub const DEFAULT_CONFIG_TOML: &str = r#"# Minecraft XDP filter configuration.
# This file is applied at load time; restart the loader after editing.
# Every option is listed with its default value.

[filter]
# Inclusive TCP destination port range to protect.
# Use the same value for both to protect a single port.
start_port = 25565
end_port = 25565

# SYN connection throttle: max new connections (SYNs) per source IP within
# each throttle window (see hit_count_reset_secs). Set to 0 to disable
# throttling.
hit_count = 10

# Length of the throttle window in seconds, enforced inside the eBPF program:
# each source IP gets its own window starting at its first SYN, and the counter
# resets in-kernel once the window expires. e.g. hit_count = 10 with
# hit_count_reset_secs = 3 allows 10 new connections per source IP every
# 3 seconds. Must be between 1 and 86400 (one day).
hit_count_reset_secs = 3

# Idle timeout for verified player connections in seconds, enforced inside the
# eBPF program: a connection's entry is removed after one to two timeout
# intervals without packets, so a returning client has to redo the handshake.
# Must be between 1 and 86400 (one day).
player_idle_timeout_secs = 60

# Enforce online-mode username rules during login inspection.
# true  -> usernames are limited to 16 characters (Mojang online mode).
# false -> allow the protocol maximum (offline / cracked servers).
online_names = true

[xdp]
# How the filter attaches to the network interface.
# "auto"   -> native driver mode if the NIC supports XDP, with automatic
#             fallback to generic mode otherwise. Recommended.
# "driver" -> force native driver mode: fastest, but fails on NICs without
#             XDP support (including most virtual machines).
# "skb"    -> force generic (skb) mode: works on any interface but is
#             slower; use it when the driver misbehaves in native mode.
mode = "auto"

# Sizes of the in-kernel connection tables below. The maps are preallocated,
# so higher limits cost kernel memory up front, not per connection.

# Connections that have not finished the Minecraft handshake yet. The
# least-recently-used entry is evicted when the table is full, bounding how
# many half-open connections an attacker can keep alive at once.
max_pending_connections = 16384

# Verified player connections. New connections cannot be verified while this
# table is full, so keep it well above the expected player count.
max_player_connections = 65535

# Source IPs tracked by the SYN throttle. When the table is full, new SYNs
# are dropped (fail closed) until expired windows are reclaimed in-kernel.
max_throttled_ips = 65535

# Capacity of ip_blacklist: source IPs that are blocked completely in kernel.
max_blacklisted_ips = 65535

[metrics]
# Collect packet statistics inside the eBPF program. Required for any metrics
# output. Adds a small per-packet cost, so it is disabled by default.
enabled = false

# Address to expose Prometheus metrics on (only used when enabled = true).
# Leave commented out to collect stats without starting the HTTP server.
# The endpoint has no authentication, so only bind to a public address
# (e.g. "0.0.0.0:1999") if you really want it reachable from outside.
# addr = "127.0.0.1:1999"

# How often the in-kernel statistics are read and published, in seconds.
poll_secs = 10

[logging]
# Verbosity of console and file logging:
# "off", "error", "warn", "info", "debug" or "trace".
# The RUST_LOG environment variable overrides this setting at runtime.
level = "info"

# The log file (xdp-loader.log) is rotated once it grows past this many
# megabytes; the 5 most recent rotated files are kept.
file_max_mb = 100
"#;

/// Runtime configuration for the XDP filter, grouped like the TOML file.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub filter: FilterConfig,
    pub xdp: XdpConfig,
    pub metrics: MetricsConfig,
    pub logging: LoggingConfig,
}

/// `[filter]` — which traffic is filtered and how strictly.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FilterConfig {
    pub start_port: u16,
    pub end_port: u16,
    pub hit_count: u32,
    pub hit_count_reset_secs: u64,
    pub player_idle_timeout_secs: u64,
    pub online_names: bool,
	pub bedrock_enabled: bool,
    pub bedrock_start_port: u16,
    pub bedrock_end_port: u16,
}

impl Default for FilterConfig {
    fn default() -> Self {
        Self {
            start_port: 25565,
            end_port: 25565,
            hit_count: 10,
            hit_count_reset_secs: 3,
            player_idle_timeout_secs: 60,
            online_names: true,
			bedrock_enabled: true,
            bedrock_start_port: 19132,
            bedrock_end_port: 19132,
        }
    }
}

/// `[xdp]` — how the program attaches and the capacity of its maps.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct XdpConfig {
    pub mode: ConfigXdpMode,
    pub max_pending_connections: u32,
    pub max_player_connections: u32,
    pub max_throttled_ips: u32,
    pub max_blacklisted_ips: u32,
}

impl Default for XdpConfig {
    fn default() -> Self {
        Self {
            mode: ConfigXdpMode::Auto,
            max_pending_connections: 16384,
            max_player_connections: 65535,
            max_throttled_ips: 65535,
            max_blacklisted_ips: 65535,
        }
    }
}

/// XDP attach mode, the `mode` option in `[xdp]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConfigXdpMode {
    Auto,
    Driver,
    Skb,
}

impl fmt::Display for ConfigXdpMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ConfigXdpMode::Auto => "auto",
            ConfigXdpMode::Driver => "driver",
            ConfigXdpMode::Skb => "skb",
        })
    }
}

/// `[metrics]` — statistics collection and the Prometheus endpoint.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MetricsConfig {
    pub enabled: bool,
    pub addr: Option<String>,
    pub poll_secs: u64,
}

impl Default for MetricsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            addr: None,
            poll_secs: 10,
        }
    }
}

/// `[logging]` — console/file log verbosity and rotation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LoggingConfig {
    pub level: LogLevel,
    pub file_max_mb: u64,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: LogLevel::Info,
            file_max_mb: 100,
        }
    }
}

/// Log verbosity, the `level` option in `[logging]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Off,
    Error,
    Warn,
    Info,
    Debug,
    Trace,
}

impl From<LogLevel> for LevelFilter {
    fn from(level: LogLevel) -> Self {
        match level {
            LogLevel::Off => LevelFilter::Off,
            LogLevel::Error => LevelFilter::Error,
            LogLevel::Warn => LevelFilter::Warn,
            LogLevel::Info => LevelFilter::Info,
            LogLevel::Debug => LevelFilter::Debug,
            LogLevel::Trace => LevelFilter::Trace,
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Config> {
        if !path.exists() {
            eprintln!(
                "Config file '{}' not found, writing documented defaults",
                path.display()
            );
            std::fs::write(path, DEFAULT_CONFIG_TOML).with_context(|| {
                format!("failed to write default config to '{}'", path.display())
            })?;
        }

        let contents = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read config file '{}'", path.display()))?;
        let config: Config = toml::from_str(&contents)
            .with_context(|| format!("failed to parse config file '{}'", path.display()))?;

        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> Result<()> {
        self.filter.validate()?;
        self.xdp.validate()?;
        self.metrics.validate()?;
        self.logging.validate()
    }
}

fn check_range(option: &str, value: u64, min: u64, max: u64) -> Result<()> {
    if value < min || value > max {
        bail!("{option} must be between {min} and {max} (got {value})");
    }
    Ok(())
}

impl FilterConfig {
    fn validate(&self) -> Result<()> {
        if self.start_port == 0 {
            bail!("[filter] start_port must be >= 1");
        }
        if self.start_port > self.end_port {
            bail!(
                "[filter] start_port ({}) must be <= end_port ({})",
                self.start_port,
                self.end_port
            );
        }
        if self.bedrock_enabled {
            if self.bedrock_start_port == 0 {
                bail!("[filter] bedrock_start_port must be >= 1");
            }
            if self.bedrock_start_port > self.bedrock_end_port {
                bail!(
                    "[filter] bedrock_start_port ({}) must be <= bedrock_end_port ({})",
                    self.bedrock_start_port,
                    self.bedrock_end_port
                );
            }
        }
        check_range(
            "[filter] hit_count_reset_secs",
            self.hit_count_reset_secs,
            1,
            86_400,
        )?;
        check_range(
            "[filter] player_idle_timeout_secs",
            self.player_idle_timeout_secs,
            1,
            86_400,
        )
    }
}

impl XdpConfig {
    fn validate(&self) -> Result<()> {
        const MAX_ENTRIES: u64 = 1 << 20;
        check_range(
            "[xdp] max_pending_connections",
            self.max_pending_connections as u64,
            1,
            MAX_ENTRIES,
        )?;
        check_range(
            "[xdp] max_player_connections",
            self.max_player_connections as u64,
            1,
            MAX_ENTRIES,
        )?;
        check_range(
            "[xdp] max_throttled_ips",
            self.max_throttled_ips as u64,
            1,
            MAX_ENTRIES,
        )?;
        check_range(
            "[xdp] max_blacklisted_ips",
            self.max_blacklisted_ips as u64,
            1,
            MAX_ENTRIES,
        )
    }
}

impl MetricsConfig {
    fn validate(&self) -> Result<()> {
        check_range("[metrics] poll_secs", self.poll_secs, 1, 3_600)
    }
}

impl LoggingConfig {
    fn validate(&self) -> Result<()> {
        check_range("[logging] file_max_mb", self.file_max_mb, 1, 10_240)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_default_matches_struct_default() {
        let parsed: Config = toml::from_str(DEFAULT_CONFIG_TOML).expect("default toml parses");
        assert_eq!(parsed, Config::default());
        parsed.validate().expect("default config is valid");
    }

    #[test]
    fn unknown_keys_are_rejected() {
        let err = toml::from_str::<Config>("nonsense_key = 1").unwrap_err();
        assert!(err.to_string().contains("nonsense_key"));
        assert!(toml::from_str::<Config>("[filter]\nnonsense_key = 1").is_err());
    }

    #[test]
    fn partial_config_falls_back_to_defaults() {
        let cfg: Config =
            toml::from_str("[filter]\nhit_count = 0\n\n[metrics]\nenabled = true").unwrap();
        assert_eq!(cfg.filter.hit_count, 0);
        assert!(cfg.metrics.enabled);
        assert_eq!(cfg.filter.start_port, 25565);
        assert_eq!(cfg.xdp.mode, ConfigXdpMode::Auto);
    }

    #[test]
    fn rejects_zero_map_capacity() {
        for option in [
            "max_pending_connections",
            "max_player_connections",
            "max_throttled_ips",
            "max_blacklisted_ips",
        ] {
            let cfg: Config = toml::from_str(&format!("[xdp]\n{option} = 0")).unwrap();
            assert!(cfg.validate().is_err(), "{option} = 0 must be rejected");
        }
    }
}