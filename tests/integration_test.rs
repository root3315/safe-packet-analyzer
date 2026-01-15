use safe_packet_analyzer::analyzer::{
    analyze_packet, AnalyzerConfig, AnalysisResult, ConnectionKey, ConnectionStateValue,
    PacketAnalyzer, PatternType, Severity,
};
use safe_packet_analyzer::error::{AnalyzerError, PacketError};
use safe_packet_analyzer::packet::{
    EthernetHeader, IpProtocol, Ipv4Header, Packet, TcpHeader, UdpHeader,
};

fn create_ethernet_frame(dest_mac: [u8; 6], src_mac: [u8; 6], ether_type: u16) -> Vec<u8> {
    let mut frame = Vec::new();
    frame.extend_from_slice(&dest_mac);
    frame.extend_from_slice(&src_mac);
    frame.extend_from_slice(&ether_type.to_be_bytes());
    frame
}

fn create_ipv4_header(
    source_ip: [u8; 4],
    dest_ip: [u8; 4],
    protocol: u8,
    total_length: u16,
) -> Vec<u8> {
    let mut header = vec![
        0x45, 0x00,
        (total_length >> 8) as u8,
        (total_length & 0xFF) as u8,
        0x00, 0x01, 0x00, 0x00,
        0x40, protocol,
        0x00, 0x00,
    ];
    header.extend_from_slice(&source_ip);
    header.extend_from_slice(&dest_ip);
    header
}

fn create_tcp_header(source_port: u16, dest_port: u16, flags: u8) -> Vec<u8> {
    let mut header = Vec::new();
    header.extend_from_slice(&source_port.to_be_bytes());
    header.extend_from_slice(&dest_port.to_be_bytes());
    header.extend_from_slice(&0u32.to_be_bytes());
    header.extend_from_slice(&0u32.to_be_bytes());
    header.extend_from_slice(&((5 << 12) | flags as u16).to_be_bytes());
    header.extend_from_slice(&0u16.to_be_bytes());
    header.extend_from_slice(&0u16.to_be_bytes());
    header.extend_from_slice(&0u16.to_be_bytes());
    header
}

fn create_udp_header(source_port: u16, dest_port: u16, length: u16) -> Vec<u8> {
    let mut header = Vec::new();
    header.extend_from_slice(&source_port.to_be_bytes());
    header.extend_from_slice(&dest_port.to_be_bytes());
    header.extend_from_slice(&length.to_be_bytes());
    header.extend_from_slice(&0u16.to_be_bytes());
    header
}

#[test]
fn test_full_tcp_packet_parsing() {
    let mut packet_data = create_ethernet_frame(
        [0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
        0x0800,
    );
    packet_data.extend(create_ipv4_header(
        [192, 168, 1, 100],
        [192, 168, 1, 1],
        6,
        60,
    ));
    packet_data.extend(create_tcp_header(12345, 80, 0x02));
    packet_data.extend_from_slice(&[0x00, 0x01, 0x02, 0x03]);

    let packet = Packet::from_bytes(&packet_data).unwrap();

    assert!(packet.ethernet.is_some());
    assert!(packet.ipv4.is_some());
    assert!(packet.tcp.is_some());
    assert_eq!(packet.tcp.as_ref().unwrap().source_port, 12345);
    assert_eq!(packet.tcp.as_ref().unwrap().destination_port, 80);
    assert_eq!(packet.payload.len(), 4);
}

#[test]
fn test_full_udp_packet_parsing() {
    let mut packet_data = create_ethernet_frame(
        [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
        [0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee],
        0x0800,
    );
    packet_data.extend(create_ipv4_header(
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        17,
        36,
    ));
    packet_data.extend(create_udp_header(53, 53, 28));
    packet_data.extend_from_slice(&[0x00, 0x01, 0x02, 0x03, 0x04]);

    let packet = Packet::from_bytes(&packet_data).unwrap();

    assert!(packet.ethernet.is_some());
    assert!(packet.ipv4.is_some());
    assert!(packet.udp.is_some());
    assert_eq!(packet.udp.as_ref().unwrap().source_port, 53);
    assert_eq!(packet.udp.as_ref().unwrap().destination_port, 53);
}

#[test]
fn test_analyzer_with_tcp_packets() {
    let mut packet_data = create_ethernet_frame(
        [0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
        0x0800,
    );
    packet_data.extend(create_ipv4_header(
        [192, 168, 1, 100],
        [192, 168, 1, 1],
        6,
        60,
    ));
    packet_data.extend(create_tcp_header(12345, 80, 0x02));

    let packet = Packet::from_bytes(&packet_data).unwrap();

    let config = AnalyzerConfig {
        max_packets: 100,
        detect_suspicious_patterns: true,
        track_connections: true,
        verbose: false,
        max_payload_scan: 4096,
    };

    let mut analyzer = PacketAnalyzer::new(config);
    let result = analyzer.analyze_packets(&[packet]).unwrap();

    assert_eq!(result.stats.total_packets, 1);
    assert_eq!(result.stats.tcp_packets, 1);
    assert_eq!(result.stats.syn_packets, 1);
    assert!(!result.connections.is_empty());
}

#[test]
fn test_analyzer_detects_suspicious_port() {
    let mut packet_data = create_ethernet_frame(
        [0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
        0x0800,
    );
    packet_data.extend(create_ipv4_header(
        [192, 168, 1, 100],
        [192, 168, 1, 1],
        6,
        60,
    ));
    packet_data.extend(create_tcp_header(12345, 4444, 0x10));

    let packet = Packet::from_bytes(&packet_data).unwrap();

    let config = AnalyzerConfig {
        max_packets: 100,
        detect_suspicious_patterns: true,
        track_connections: true,
        verbose: false,
        max_payload_scan: 4096,
    };

    let mut analyzer = PacketAnalyzer::new(config);
    let result = analyzer.analyze_packets(&[packet]).unwrap();

    assert!(result.stats.suspicious_patterns_found > 0);
    assert!(result
        .suspicious_patterns
        .iter()
        .any(|p| p.pattern_type == PatternType::SuspiciousPort));
}

#[test]
fn test_connection_tracking() {
    let mut packet1 = create_ethernet_frame(
        [0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
        0x0800,
    );
    packet1.extend(create_ipv4_header(
        [192, 168, 1, 100],
        [192, 168, 1, 1],
        6,
        60,
    ));
    packet1.extend(create_tcp_header(12345, 80, 0x02));

    let mut packet2 = create_ethernet_frame(
        [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
        [0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        0x0800,
    );
    packet2.extend(create_ipv4_header(
        [192, 168, 1, 1],
        [192, 168, 1, 100],
        6,
        60,
    ));
    packet2.extend(create_tcp_header(80, 12345, 0x12));

    let p1 = Packet::from_bytes(&packet1).unwrap();
    let p2 = Packet::from_bytes(&packet2).unwrap();

    let config = AnalyzerConfig {
        max_packets: 100,
        detect_suspicious_patterns: false,
        track_connections: true,
        verbose: false,
        max_payload_scan: 4096,
    };

    let mut analyzer = PacketAnalyzer::new(config);
    let result = analyzer.analyze_packets(&[p1, p2]).unwrap();

    assert_eq!(result.connections.len(), 1);

    let key = ConnectionKey::new([192, 168, 1, 100], 12345, [192, 168, 1, 1], 80);
    let normalized = key.normalize();
    assert!(result.connections.contains_key(&normalized));

    let state = result.connections.get(&normalized).unwrap();
    assert_eq!(state.state, ConnectionStateValue::SynReceived);
}

#[test]
fn test_packet_analysis_function() {
    let mut packet_data = create_ethernet_frame(
        [0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
        0x0800,
    );
    packet_data.extend(create_ipv4_header(
        [192, 168, 1, 100],
        [192, 168, 1, 1],
        6,
        60,
    ));
    packet_data.extend(create_tcp_header(12345, 80, 0x02));

    let packet = Packet::from_bytes(&packet_data).unwrap();
    let analysis = analyze_packet(&packet);

    assert!(analysis.has_ethernet);
    assert!(analysis.has_ipv4);
    assert!(analysis.has_tcp);
    assert!(!analysis.has_udp);
    assert!(analysis.protocol_summary.contains("TCP"));
}

#[test]
fn test_empty_packet_error() {
    let result = Packet::from_bytes(&[]);
    assert!(result.is_err());
    assert!(matches!(
        result.unwrap_err(),
        AnalyzerError::Packet(PacketError::InvalidPacketSize(_))
    ));
}

#[test]
fn test_insufficient_data_error() {
    let result = Packet::from_bytes(&[0x00, 0x01, 0x02]);
    assert!(result.is_ok());
    let packet = result.unwrap();
    assert!(packet.ethernet.is_none());
}

#[test]
fn test_max_packets_limit() {
    let mut packet_data = create_ethernet_frame(
        [0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
        0x0800,
    );
    packet_data.extend(create_ipv4_header(
        [192, 168, 1, 100],
        [192, 168, 1, 1],
        6,
        60,
    ));
    packet_data.extend(create_tcp_header(12345, 80, 0x02));

    let packet = Packet::from_bytes(&packet_data).unwrap();
    let packets = vec![packet.clone(), packet.clone(), packet.clone()];

    let config = AnalyzerConfig {
        max_packets: 2,
        detect_suspicious_patterns: false,
        track_connections: false,
        verbose: false,
        max_payload_scan: 4096,
    };

    let mut analyzer = PacketAnalyzer::new(config);
    let result = analyzer.analyze_packets(&packets).unwrap();

    assert_eq!(result.packets_analyzed, 2);
    assert_eq!(result.stats.total_packets, 2);
}

#[test]
fn test_analyzer_reset() {
    let mut packet_data = create_ethernet_frame(
        [0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
        0x0800,
    );
    packet_data.extend(create_ipv4_header(
        [192, 168, 1, 100],
        [192, 168, 1, 1],
        6,
        60,
    ));
    packet_data.extend(create_tcp_header(12345, 80, 0x02));

    let packet = Packet::from_bytes(&packet_data).unwrap();

    let config = AnalyzerConfig::default();
    let mut analyzer = PacketAnalyzer::new(config);
    let _ = analyzer.analyze_packets(&[packet]);

    assert_eq!(analyzer.get_stats().total_packets, 1);

    analyzer.reset();

    assert_eq!(analyzer.get_stats().total_packets, 0);
    assert_eq!(analyzer.packets_analyzed, 0);
}

#[test]
fn test_ipv4_protocol_enum() {
    assert_eq!(IpProtocol::from(1), IpProtocol::Icmp);
    assert_eq!(IpProtocol::from(6), IpProtocol::Tcp);
    assert_eq!(IpProtocol::from(17), IpProtocol::Udp);
    assert_eq!(IpProtocol::from(99), IpProtocol::Unknown(99));

    assert_eq!(format!("{}", IpProtocol::Tcp), "TCP");
    assert_eq!(format!("{}", IpProtocol::Udp), "UDP");
    assert_eq!(format!("{}", IpProtocol::Icmp), "ICMP");
    assert_eq!(format!("{}", IpProtocol::Unknown(47)), "Unknown(47)");
}

#[test]
fn test_severity_levels() {
    let severities = vec![
        Severity::Low,
        Severity::Medium,
        Severity::High,
        Severity::Critical,
    ];

    for severity in severities {
        let cloned = severity.clone();
        assert_eq!(severity, cloned);
    }
}

#[test]
fn test_connection_key_normalization() {
    let key1 = ConnectionKey::new([192, 168, 1, 1], 80, [10, 0, 0, 1], 12345);
    let key2 = ConnectionKey::new([10, 0, 0, 1], 12345, [192, 168, 1, 1], 80);

    assert_ne!(key1, key2);
    assert_eq!(key1.normalize(), key2.normalize());
}

#[test]
fn test_ethernet_header_display() {
    let data = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x08, 0x00,
    ];
    let (header, _) = EthernetHeader::from_bytes(&data).unwrap();
    let display = format!("{}", header);
    assert!(display.contains("Ethernet"));
    assert!(display.contains("00:11:22:33:44:55"));
    assert!(display.contains("ff:ff:ff:ff:ff:ff"));
}

#[test]
fn test_ipv4_header_display() {
    let data = [
        0x45, 0x00, 0x00, 0x28,
        0x00, 0x01, 0x00, 0x00,
        0x40, 0x06, 0x00, 0x00,
        0xc0, 0xa8, 0x01, 0x01,
        0xc0, 0xa8, 0x01, 0x02,
    ];
    let (header, _) = Ipv4Header::from_bytes(&data).unwrap();
    let display = format!("{}", header);
    assert!(display.contains("IPv4"));
    assert!(display.contains("192.168.1.1"));
    assert!(display.contains("192.168.1.2"));
    assert!(display.contains("TCP"));
}

#[test]
fn test_tcp_header_display() {
    let data = [
        0x00, 0x50, 0x00, 0x35,
        0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
        0x50, 0x02, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
    ];
    let (header, _) = TcpHeader::from_bytes(&data).unwrap();
    let display = format!("{}", header);
    assert!(display.contains("TCP"));
    assert!(display.contains("80"));
    assert!(display.contains("53"));
    assert!(display.contains("SYN"));
}

#[test]
fn test_udp_header_display() {
    let data = [
        0x00, 0x35, 0x00, 0x35,
        0x00, 0x08, 0x00, 0x00,
    ];
    let (header, _) = UdpHeader::from_bytes(&data).unwrap();
    let display = format!("{}", header);
    assert!(display.contains("UDP"));
    assert!(display.contains("53"));
}

#[test]
fn test_packet_display() {
    let mut packet_data = create_ethernet_frame(
        [0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
        0x0800,
    );
    packet_data.extend(create_ipv4_header(
        [192, 168, 1, 100],
        [192, 168, 1, 1],
        6,
        60,
    ));
    packet_data.extend(create_tcp_header(12345, 80, 0x02));

    let packet = Packet::from_bytes(&packet_data).unwrap();
    let display = format!("{}", packet);

    assert!(display.contains("Packet"));
    assert!(display.contains("bytes"));
    assert!(display.contains("Ethernet"));
    assert!(display.contains("IPv4"));
    assert!(display.contains("TCP"));
}
