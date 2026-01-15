use clap::{Parser, Subcommand};
use env_logger::Env;
use log::{error, info, warn};
use safe_packet_analyzer::analyzer::{AnalyzerConfig, PacketAnalyzer};
use safe_packet_analyzer::packet::Packet;
use safe_packet_analyzer::{get_info, NAME, VERSION};
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser, Debug)]
#[command(name = NAME)]
#[command(version = VERSION)]
#[command(about = "Memory-safe network packet analyzer for secure packet inspection")]
#[command(long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,

    #[arg(short, long, help = "Enable verbose output")]
    verbose: bool,

    #[arg(
        short,
        long,
        help = "Maximum number of packets to analyze",
        default_value = "10000"
    )]
    max_packets: usize,

    #[arg(
        short,
        long,
        help = "Disable suspicious pattern detection"
    )]
    no_pattern_detection: bool,

    #[arg(
        short,
        long,
        help = "Disable connection tracking"
    )]
    no_connection_tracking: bool,
}

#[derive(Subcommand, Debug)]
enum Commands {
    #[command(about = "Analyze packets from a file")]
    Analyze {
        #[arg(help = "Path to the packet file (raw binary format)")]
        file: PathBuf,

        #[arg(
            short,
            long,
            help = "Output format (text, json)",
            default_value = "text"
        )]
        format: String,
    },

    #[command(about = "Parse and display a single packet")]
    Parse {
        #[arg(help = "Packet data as hex string (e.g., 'ff:ff:ff:ff:ff:ff:00:11:22:33:44:55:08:00')")]
        hex_data: String,
    },

    #[command(about = "Run built-in demonstration")]
    Demo,

    #[command(about = "Display library information")]
    Info,
}

fn main() -> ExitCode {
    env_logger::Builder::from_env(Env::default().default_filter_or("info")).init();

    let cli = Cli::parse();

    match &cli.command {
        Some(Commands::Analyze { file, format }) => {
            return cmd_analyze(file, format, &cli);
        }
        Some(Commands::Parse { hex_data }) => {
            return cmd_parse(hex_data);
        }
        Some(Commands::Demo) => {
            return cmd_demo(&cli);
        }
        Some(Commands::Info) => {
            return cmd_info();
        }
        None => {
            println!("Safe Packet Analyzer v{}", VERSION);
            println!("Use --help for usage information");
            println!();
            println!("Quick start:");
            println!("  {} demo          Run built-in demonstration", NAME);
            println!("  {} info           Display library information", NAME);
            println!("  {} analyze <file> Analyze packets from a file", NAME);
            return ExitCode::SUCCESS;
        }
    }
}

fn cmd_analyze(file: &PathBuf, format: &str, cli: &Cli) -> ExitCode {
    info!("Analyzing file: {:?}", file);

    if !file.exists() {
        error!("File not found: {:?}", file);
        return ExitCode::FAILURE;
    }

    let config = build_config(cli);
    let packets = match read_packets_from_file(file) {
        Ok(p) => p,
        Err(e) => {
            error!("Failed to read packets: {}", e);
            return ExitCode::FAILURE;
        }
    };

    if packets.is_empty() {
        warn!("No packets found in file");
        return ExitCode::SUCCESS;
    }

    let mut analyzer = PacketAnalyzer::new(config);
    match analyzer.analyze_packets(&packets) {
        Ok(result) => {
            match format {
                "json" => {
                    println!("{}", format_result_json(&result));
                }
                _ => {
                    print_result_text(&result);
                }
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            error!("Analysis failed: {}", e);
            ExitCode::FAILURE
        }
    }
}

fn cmd_parse(hex_data: &str) -> ExitCode {
    let cleaned = hex_data.replace(':', "").replace(' ', "");
    let bytes = match hex::decode(&cleaned) {
        Ok(b) => b,
        Err(e) => {
            error!("Invalid hex data: {}", e);
            return ExitCode::FAILURE;
        }
    };

    match Packet::from_bytes(&bytes) {
        Ok(packet) => {
            println!("{}", packet);
            ExitCode::SUCCESS
        }
        Err(e) => {
            error!("Failed to parse packet: {}", e);
            ExitCode::FAILURE
        }
    }
}

fn cmd_demo(cli: &Cli) -> ExitCode {
    println!("Safe Packet Analyzer Demonstration");
    println!("==================================\n");

    let config = build_config(cli);
    let mut analyzer = PacketAnalyzer::new(config);

    let demo_packets = generate_demo_packets();
    println!("Generated {} demo packets for analysis\n", demo_packets.len());

    match analyzer.analyze_packets(&demo_packets) {
        Ok(result) => {
            print_result_text(&result);

            if !result.suspicious_patterns.is_empty() {
                println!("\nSuspicious Patterns Detected:");
                println!("---------------------------");
                for pattern in &result.suspicious_patterns {
                    println!(
                        "  [{}] {}: {}",
                        severity_to_str(&pattern.severity),
                        pattern.pattern_type,
                        pattern.description
                    );
                }
            }

            if !result.connections.is_empty() {
                println!("\nTracked Connections:");
                println!("--------------------");
                for (key, state) in &result.connections {
                    println!(
                        "  {}:{} <-> {}:{} ({}, {} packets)",
                        ip_to_string(&key.source_ip),
                        key.source_port,
                        ip_to_string(&key.dest_ip),
                        key.dest_port,
                        connection_state_to_str(&state.state),
                        state.packets_sent + state.packets_received
                    );
                }
            }

            ExitCode::SUCCESS
        }
        Err(e) => {
            error!("Demo analysis failed: {}", e);
            ExitCode::FAILURE
        }
    }
}

fn cmd_info() -> ExitCode {
    println!("{} v{}", NAME, VERSION);
    println!();
    println!("A memory-safe network packet analyzer written in Rust.");
    println!();
    println!("Features:");
    println!("  - Ethernet frame parsing");
    println!("  - IPv4 header parsing and checksum verification");
    println!("  - TCP/UDP header parsing");
    println!("  - Connection state tracking");
    println!("  - Suspicious pattern detection");
    println!("  - Memory-safe by design (Rust ownership model)");
    println!();
    println!("Supported Protocols:");
    println!("  - Ethernet II");
    println!("  - IPv4");
    println!("  - TCP");
    println!("  - UDP");
    println!("  - ICMP (basic support)");
    ExitCode::SUCCESS
}

fn build_config(cli: &Cli) -> AnalyzerConfig {
    AnalyzerConfig {
        max_packets: cli.max_packets,
        detect_suspicious_patterns: !cli.no_pattern_detection,
        track_connections: !cli.no_connection_tracking,
        verbose: cli.verbose,
        ..Default::default()
    }
}

fn read_packets_from_file(path: &PathBuf) -> io::Result<Vec<Packet>> {
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    let mut packets = Vec::new();
    let mut buffer = Vec::new();

    reader.read_to_end(&mut buffer)?;

    let mut offset = 0;
    while offset < buffer.len() {
        if offset + 2 > buffer.len() {
            break;
        }

        let packet_len = u16::from_be_bytes([buffer[offset], buffer[offset + 1]]) as usize;
        offset += 2;

        if offset + packet_len > buffer.len() {
            warn!("Incomplete packet at offset {}, skipping", offset);
            break;
        }

        let packet_data = &buffer[offset..offset + packet_len];
        match Packet::from_bytes(packet_data) {
            Ok(packet) => packets.push(packet),
            Err(e) => {
                warn!("Failed to parse packet at offset {}: {}", offset, e);
            }
        }
        offset += packet_len;
    }

    Ok(packets)
}

fn generate_demo_packets() -> Vec<Packet> {
    let mut packets = Vec::new();

    let broadcast_ethernet = vec![
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x08, 0x00,
    ];

    let ipv4_tcp_header = vec![
        0x45, 0x00, 0x00, 0x28,
        0x00, 0x01, 0x00, 0x00,
        0x40, 0x06, 0x00, 0x00,
        0xc0, 0xa8, 0x01, 0x01,
        0xc0, 0xa8, 0x01, 0x02,
        0x00, 0x50, 0x00, 0x35,
        0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
        0x50, 0x02, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
    ];

    let mut syn_packet = broadcast_ethernet.clone();
    syn_packet.extend_from_slice(&ipv4_tcp_header);
    if let Ok(packet) = Packet::from_bytes(&syn_packet) {
        packets.push(packet);
    }

    let mut ack_packet = broadcast_ethernet.clone();
    ack_packet.extend_from_slice(&[
        0x45, 0x00, 0x00, 0x28,
        0x00, 0x02, 0x00, 0x00,
        0x40, 0x06, 0x00, 0x00,
        0xc0, 0xa8, 0x01, 0x02,
        0xc0, 0xa8, 0x01, 0x01,
        0x00, 0x35, 0x00, 0x50,
        0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x01,
        0x50, 0x12, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
    ]);
    if let Ok(packet) = Packet::from_bytes(&ack_packet) {
        packets.push(packet);
    }

    let mut udp_packet = broadcast_ethernet.clone();
    udp_packet.extend_from_slice(&[
        0x45, 0x00, 0x00, 0x1c,
        0x00, 0x03, 0x00, 0x00,
        0x40, 0x11, 0x00, 0x00,
        0x0a, 0x00, 0x00, 0x01,
        0x0a, 0x00, 0x00, 0x02,
        0x00, 0x35, 0x00, 0x35,
        0x00, 0x08, 0x00, 0x00,
    ]);
    if let Ok(packet) = Packet::from_bytes(&udp_packet) {
        packets.push(packet);
    }

    let mut suspicious_packet = broadcast_ethernet.clone();
    suspicious_packet.extend_from_slice(&[
        0x45, 0x00, 0x00, 0x28,
        0x00, 0x04, 0x00, 0x00,
        0x40, 0x06, 0x00, 0x00,
        0xc0, 0xa8, 0x01, 0x64,
        0xc0, 0xa8, 0x01, 0x01,
        0x00, 0x50, 0x00, 0x11,
        0x5c, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
        0x50, 0x02, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
    ]);
    if let Ok(packet) = Packet::from_bytes(&suspicious_packet) {
        packets.push(packet);
    }

    packets
}

fn print_result_text(result: &safe_packet_analyzer::analyzer::AnalysisResult) {
    println!("Analysis Results");
    println!("================");
    println!();
    println!("Statistics:");
    println!("  Total packets:      {}", result.stats.total_packets);
    println!("  Total bytes:        {}", result.stats.total_bytes);
    println!("  TCP packets:        {}", result.stats.tcp_packets);
    println!("  UDP packets:        {}", result.stats.udp_packets);
    println!("  ICMP packets:       {}", result.stats.icmp_packets);
    println!("  Other packets:      {}", result.stats.other_packets);
    println!("  SYN packets:        {}", result.stats.syn_packets);
    println!("  FIN packets:        {}", result.stats.fin_packets);
    println!("  RST packets:        {}", result.stats.rst_packets);
    println!("  Unique sources:     {}", result.stats.unique_sources);
    println!("  Unique dests:       {}", result.stats.unique_destinations);
    println!("  Suspicious found:   {}", result.stats.suspicious_patterns_found);
    println!();
    println!("Analysis completed in {} ms", result.analysis_time_ms);
}

fn format_result_json(result: &safe_packet_analyzer::analyzer::AnalysisResult) -> String {
    format!(
        r#"{{"stats":{{"total_packets":{},"total_bytes":{},"tcp_packets":{},"udp_packets":{},"icmp_packets":{},"other_packets":{},"syn_packets":{},"fin_packets":{},"rst_packets":{},"unique_sources":{},"unique_destinations":{},"suspicious_patterns_found":{}}},"packets_analyzed":{},"analysis_time_ms":{}}}"#,
        result.stats.total_packets,
        result.stats.total_bytes,
        result.stats.tcp_packets,
        result.stats.udp_packets,
        result.stats.icmp_packets,
        result.stats.other_packets,
        result.stats.syn_packets,
        result.stats.fin_packets,
        result.stats.rst_packets,
        result.stats.unique_sources,
        result.stats.unique_destinations,
        result.stats.suspicious_patterns_found,
        result.packets_analyzed,
        result.analysis_time_ms
    )
}

fn severity_to_str(severity: &safe_packet_analyzer::analyzer::Severity) -> &'static str {
    match severity {
        safe_packet_analyzer::analyzer::Severity::Low => "LOW",
        safe_packet_analyzer::analyzer::Severity::Medium => "MEDIUM",
        safe_packet_analyzer::analyzer::Severity::High => "HIGH",
        safe_packet_analyzer::analyzer::Severity::Critical => "CRITICAL",
    }
}

fn connection_state_to_str(state: &safe_packet_analyzer::analyzer::ConnectionStateValue) -> &'static str {
    match state {
        safe_packet_analyzer::analyzer::ConnectionStateValue::New => "NEW",
        safe_packet_analyzer::analyzer::ConnectionStateValue::SynSent => "SYN_SENT",
        safe_packet_analyzer::analyzer::ConnectionStateValue::SynReceived => "SYN_RECEIVED",
        safe_packet_analyzer::analyzer::ConnectionStateValue::Established => "ESTABLISHED",
        safe_packet_analyzer::analyzer::ConnectionStateValue::FinWait => "FIN_WAIT",
        safe_packet_analyzer::analyzer::ConnectionStateValue::Closed => "CLOSED",
        safe_packet_analyzer::analyzer::ConnectionStateValue::Reset => "RESET",
    }
}

fn ip_to_string(ip: &[u8; 4]) -> String {
    format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
}

mod hex {
    pub fn decode(hex_str: &str) -> Result<Vec<u8>, String> {
        if hex_str.len() % 2 != 0 {
            return Err("Hex string must have even length".to_string());
        }

        let mut bytes = Vec::with_capacity(hex_str.len() / 2);
        for i in (0..hex_str.len()).step_by(2) {
            let byte_str = &hex_str[i..i + 2];
            match u8::from_str_radix(byte_str, 16) {
                Ok(byte) => bytes.push(byte),
                Err(_) => return Err(format!("Invalid hex byte: {}", byte_str)),
            }
        }
        Ok(bytes)
    }
}
