use std::process::Command;

fn main() {
    for source in [
        "xdp/minecraft_filter.c",
        "xdp/common.h",
        "xdp/config.h",
        "xdp/protocol.h",
        "xdp/stats.h",
        "xdp/varint.h",
    ] {
        println!("cargo:rerun-if-changed={source}");
    }

    // Base arguments
    let mut args = vec![
        "-Wall",
        "-Wextra",
        "-Wno-language-extension-token",
        "-O2",
        "-g",
        "-target",
        "bpf",
        "-mcpu=v3",
        "-c",
        "minecraft_filter.c",
        "-o",
        "minecraft_filter.o",
    ];

    // Read Cargo features and pass them as C preprocessor macros
    if std::env::var("CARGO_FEATURE_IP_BLACKLIST").is_ok() {
        args.push("-DIP_BLACKLIST=1");
    }
    
    // Add PROMETHEUS_METRICS feature bridge if needed in your C code
    if std::env::var("CARGO_FEATURE_PROMETHEUS_METRICS").is_ok() {
        args.push("-DPROMETHEUS_METRICS=1");
    }

    let output = Command::new("clang")
        .args(&args)
        .current_dir("xdp")
        .output()
        .expect("failed to run clang, is LLVM/clang installed?");

    if !output.status.success() {
        panic!(
            "clang compilation failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}