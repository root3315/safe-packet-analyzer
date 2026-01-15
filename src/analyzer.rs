use chrono::{DateTime, Utc};
use std::collections::HashMap;
use std::sync::Arc;

use crate::error::{AnalysisError, Result};
use crate::packet::{IpProtocol, Ipv6Address, Packet, TcpHeader};

/// Configuration for the packet analyzer
#[derive(Debug, Clone)]
pub struct AnalyzerConfig {
    pub max_packets: usize,
    pub max_payload_scan: usize,
    pub detect_suspicious_patterns: bool,
    pub track_connections: bool,
    pub verbose: bool,
}

impl Default for AnalyzerConfig {
    fn default() -> Self {
        AnalyzerConfig {
            max_packets: 10000,
            max_payload_scan: 4096,
            detect_suspicious_patterns: true,
            track_connections: true,
            verbose: false,
        }
    }
}

/// Statistics collected during packet analysis
#[derive(Debug, Clone, Default)]
pub struct AnalysisStats {
    pub total_packets: usize,
    pub total_bytes: usize,
    pub tcp_packets: usize,
    pub udp_packets: usize,
    pub icmp_packets: usize,
    pub other_packets: usize,
    pub syn_packets: usize,
    pub fin_packets: usize,
    pub rst_packets: usize,
    pub unique_sources: usize,
    pub unique_destinations: usize,
    pub suspicious_patterns_found: usize,
    pub ipv6_packets: usize,
}

/// Connection tracking information
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum IpAddress {
    Ipv4([u8; 4]),
    Ipv6(Ipv6Address),
}

impl IpAddress {
    pub fn to_string(&self) -> String {
        match self {
            IpAddress::Ipv4(ip) => format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]),
            IpAddress::Ipv6(ip) => ip.to_compressed_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ConnectionKey {
    pub source_ip: IpAddress,
    pub source_port: u16,
    pub dest_ip: IpAddress,
    pub dest_port: u16,
}

impl ConnectionKey {
    pub fn new(source_ip: IpAddress, source_port: u16, dest_ip: IpAddress, dest_port: u16) -> Self {
        ConnectionKey {
            source_ip,
            source_port,
            dest_ip,
            dest_port,
        }
    }

    pub fn normalize(&self) -> ConnectionKey {
        if (&self.source_ip, self.source_port) > (&self.dest_ip, self.dest_port) {
            ConnectionKey {
                source_ip: self.dest_ip.clone(),
                source_port: self.dest_port,
                dest_ip: self.source_ip.clone(),
                dest_port: self.source_port,
            }
        } else {
            self.clone()
        }
    }
}

/// Information about a tracked connection
#[derive(Debug, Clone)]
pub struct ConnectionState {
    pub packets_sent: usize,
    pub packets_received: usize,
    pub bytes_sent: usize,
    pub bytes_received: usize,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub state: ConnectionStateValue,
}

#[derive(Debug, Clone, PartialEq)]
pub enum ConnectionStateValue {
    New,
    SynSent,
    SynReceived,
    Established,
    FinWait,
    Closed,
    Reset,
}

impl Default for ConnectionState {
    fn default() -> Self {
        let now = Utc::now();
        ConnectionState {
            packets_sent: 0,
            packets_received: 0,
            bytes_sent: 0,
            bytes_received: 0,
            first_seen: now,
            last_seen: now,
            state: ConnectionStateValue::New,
        }
    }
}

/// Suspicious pattern detected in packet analysis
#[derive(Debug, Clone)]
pub struct SuspiciousPattern {
    pub packet_index: usize,
    pub pattern_type: PatternType,
    pub description: String,
    pub severity: Severity,
}

#[derive(Debug, Clone, PartialEq)]
pub enum PatternType {
    PortScan,
    SynFlood,
    UnusualFlags,
    LargePayload,
    SuspiciousPort,
    MalformedHeader,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

/// Result of analyzing a batch of packets
#[derive(Debug, Clone)]
pub struct AnalysisResult {
    pub stats: AnalysisStats,
    pub connections: HashMap<ConnectionKey, ConnectionState>,
    pub suspicious_patterns: Vec<SuspiciousPattern>,
    pub packets_analyzed: usize,
    pub analysis_time_ms: u64,
}

/// Main packet analyzer struct
pub struct PacketAnalyzer {
    config: AnalyzerConfig,
    stats: AnalysisStats,
    connections: HashMap<ConnectionKey, ConnectionState>,
    suspicious_patterns: Vec<SuspiciousPattern>,
    source_ips: std::collections::HashSet<IpAddress>,
    dest_ips: std::collections::HashSet<IpAddress>,
    syn_counts: HashMap<IpAddress, usize>,
    packets_analyzed: usize,
}

impl PacketAnalyzer {
    pub fn new(config: AnalyzerConfig) -> Self {
        PacketAnalyzer {
            config,
            stats: AnalysisStats::default(),
            connections: HashMap::new(),
            suspicious_patterns: Vec::new(),
            source_ips: std::collections::HashSet::new(),
            dest_ips: std::collections::HashSet::new(),
            syn_counts: HashMap::new(),
            packets_analyzed: 0,
        }
    }

    pub fn analyze_packets(&mut self, packets: &[Packet]) -> Result<AnalysisResult> {
        let start_time = std::time::Instant::now();

        for (index, packet) in packets.iter().enumerate() {
            if self.packets_analyzed >= self.config.max_packets {
                break;
            }

            self.analyze_single_packet(index, packet)?;
            self.packets_analyzed += 1;
        }

        let analysis_time = start_time.elapsed().as_millis() as u64;

        self.stats.unique_sources = self.source_ips.len();
        self.stats.unique_destinations = self.dest_ips.len();

        Ok(AnalysisResult {
            stats: self.stats.clone(),
            connections: self.connections.clone(),
            suspicious_patterns: self.suspicious_patterns.clone(),
            packets_analyzed: self.packets_analyzed,
            analysis_time_ms: analysis_time,
        })
    }

    fn analyze_single_packet(&mut self, index: usize, packet: &Packet) -> Result<()> {
        self.stats.total_packets += 1;
        self.stats.total_bytes += packet.size();

        if let Some(ref ipv4) = packet.ipv4 {
            self.source_ips.insert(IpAddress::Ipv4(ipv4.source_ip));
            self.dest_ips.insert(IpAddress::Ipv4(ipv4.destination_ip));

            match ipv4.protocol {
                IpProtocol::Tcp => {
                    self.stats.tcp_packets += 1;
                    self.analyze_tcp_packet(index, packet, IpAddress::Ipv4(ipv4.source_ip), IpAddress::Ipv4(ipv4.destination_ip), ipv4)?;
                }
                IpProtocol::Udp => {
                    self.stats.udp_packets += 1;
                }
                IpProtocol::Icmp => {
                    self.stats.icmp_packets += 1;
                }
                _ => {
                    self.stats.other_packets += 1;
                }
            }
        }

        if let Some(ref ipv6) = packet.ipv6 {
            self.stats.ipv6_packets += 1;
            self.source_ips.insert(IpAddress::Ipv6(ipv6.source_ip));
            self.dest_ips.insert(IpAddress::Ipv6(ipv6.destination_ip));

            match ipv6.next_header {
                IpProtocol::Tcp => {
                    self.stats.tcp_packets += 1;
                    self.analyze_tcp_packet(index, packet, IpAddress::Ipv6(ipv6.source_ip), IpAddress::Ipv6(ipv6.destination_ip), ipv6)?;
                }
                IpProtocol::Udp => {
                    self.stats.udp_packets += 1;
                }
                IpProtocol::Icmp => {
                    self.stats.icmp_packets += 1;
                }
                _ => {
                    self.stats.other_packets += 1;
                }
            }
        }

        if self.config.detect_suspicious_patterns {
            self.scan_payload_for_patterns(index, packet)?;
        }

        Ok(())
    }

    fn analyze_tcp_packet(
        &mut self,
        index: usize,
        packet: &Packet,
        source_ip: IpAddress,
        dest_ip: IpAddress,
        ip_header: &dyn TcpIpHeader,
    ) -> Result<()> {
        if let Some(ref tcp) = packet.tcp {
            let flags = tcp.flags;

            if flags & 0x02 != 0 {
                self.stats.syn_packets += 1;
                let count = self.syn_counts.entry(source_ip.clone()).or_insert(0);
                *count += 1;

                if *count > 100 {
                    self.report_suspicious(
                        index,
                        PatternType::SynFlood,
                        format!(
                            "Potential SYN flood from {}",
                            source_ip.to_string()
                        ),
                        Severity::High,
                    );
                }
            }

            if flags & 0x01 != 0 {
                self.stats.fin_packets += 1;
            }

            if flags & 0x04 != 0 {
                self.stats.rst_packets += 1;
            }

            if self.config.track_connections {
                self.track_connection(packet, tcp, source_ip, dest_ip);
            }

            if self.is_unusual_flag_combination(flags) {
                self.report_suspicious(
                    index,
                    PatternType::UnusualFlags,
                    format!("Unusual TCP flag combination: {}", TcpHeader::flags_to_string(flags)),
                    Severity::Medium,
                );
            }
        }

        Ok(())
    }

    fn track_connection(&mut self, packet: &Packet, tcp: &TcpHeader, source_ip: IpAddress, dest_ip: IpAddress) {
        let key = ConnectionKey::new(
            source_ip,
            tcp.source_port,
            dest_ip,
            tcp.destination_port,
        );
        let normalized_key = key.normalize();

        let state = self
            .connections
            .entry(normalized_key.clone())
            .or_insert_with(ConnectionState::default);

        state.last_seen = Utc::now();

        if tcp.flags & 0x02 != 0 && tcp.flags & 0x10 == 0 {
            state.state = ConnectionStateValue::SynSent;
        } else if tcp.flags & 0x12 == 0x12 {
            state.state = ConnectionStateValue::SynReceived;
        } else if tcp.flags & 0x10 != 0 {
            state.state = ConnectionStateValue::Established;
        }

        if key.source_ip == source_ip {
            state.packets_sent += 1;
            state.bytes_sent += packet.payload.len();
        } else {
            state.packets_received += 1;
            state.bytes_received += packet.payload.len();
        }
    }

    fn is_unusual_flag_combination(&self, flags: u8) -> bool {
        let syn = flags & 0x02 != 0;
        let fin = flags & 0x01 != 0;
        let rst = flags & 0x04 != 0;

        (syn && fin) || (syn && rst) || (fin && rst && flags == 0x07)
    }

    fn scan_payload_for_patterns(&mut self, index: usize, packet: &Packet) -> Result<()> {
        let scan_limit = std::cmp::min(packet.payload.len(), self.config.max_payload_scan);

        if scan_limit > 10_000_000 {
            return Err(AnalysisError::BufferOverflowPrevented {
                requested: scan_limit,
            }
            .into());
        }

        let suspicious_ports = [4444, 5555, 6666, 31337, 12345];
        if let Some(ref tcp) = packet.tcp {
            if suspicious_ports.contains(&tcp.source_port) || suspicious_ports.contains(&tcp.destination_port) {
                self.report_suspicious(
                    index,
                    PatternType::SuspiciousPort,
                    format!("Connection to suspicious port: {}", tcp.destination_port),
                    Severity::Medium,
                );
            }
        }

        if packet.payload.len() > 65000 {
            self.report_suspicious(
                index,
                PatternType::LargePayload,
                format!("Unusually large payload: {} bytes", packet.payload.len()),
                Severity::Low,
            );
        }

        Ok(())
    }

    fn report_suspicious(
        &mut self,
        packet_index: usize,
        pattern_type: PatternType,
        description: String,
        severity: Severity,
    ) {
        self.suspicious_patterns.push(SuspiciousPattern {
            packet_index,
            pattern_type,
            description,
            severity,
        });
        self.stats.suspicious_patterns_found += 1;
    }

    pub fn get_stats(&self) -> &AnalysisStats {
        &self.stats
    }

    pub fn reset(&mut self) {
        self.stats = AnalysisStats::default();
        self.connections.clear();
        self.suspicious_patterns.clear();
        self.source_ips.clear();
        self.dest_ips.clear();
        self.syn_counts.clear();
        self.packets_analyzed = 0;
    }
}

trait TcpIpHeader {
    fn source_ip_addr(&self) -> IpAddress;
    fn dest_ip_addr(&self) -> IpAddress;
}

impl TcpIpHeader for crate::packet::Ipv4Header {
    fn source_ip_addr(&self) -> IpAddress {
        IpAddress::Ipv4(self.source_ip)
    }

    fn dest_ip_addr(&self) -> IpAddress {
        IpAddress::Ipv4(self.destination_ip)
    }
}

impl TcpIpHeader for crate::packet::Ipv6Header {
    fn source_ip_addr(&self) -> IpAddress {
        IpAddress::Ipv6(self.source_ip)
    }

    fn dest_ip_addr(&self) -> IpAddress {
        IpAddress::Ipv6(self.destination_ip)
    }
}

/// Analyze a single packet and return detailed information
pub fn analyze_packet(packet: &Packet) -> PacketAnalysis {
    PacketAnalysis {
        size: packet.size(),
        has_ethernet: packet.ethernet.is_some(),
        has_ipv4: packet.ipv4.is_some(),
        has_ipv6: packet.ipv6.is_some(),
        has_tcp: packet.tcp.is_some(),
        has_udp: packet.udp.is_some(),
        payload_size: packet.payload.len(),
        protocol_summary: packet.protocol_summary(),
    }
}

#[derive(Debug, Clone)]
pub struct PacketAnalysis {
    pub size: usize,
    pub has_ethernet: bool,
    pub has_ipv4: bool,
    pub has_ipv6: bool,
    pub has_tcp: bool,
    pub has_udp: bool,
    pub payload_size: usize,
    pub protocol_summary: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::Packet;

    #[test]
    fn test_analyzer_config_default() {
        let config = AnalyzerConfig::default();
        assert_eq!(config.max_packets, 10000);
        assert!(config.detect_suspicious_patterns);
        assert!(config.track_connections);
    }

    #[test]
    fn test_connection_key_normalize() {
        let key1 = ConnectionKey::new(IpAddress::Ipv4([192, 168, 1, 1]), 80, IpAddress::Ipv4([10, 0, 0, 1]), 12345);
        let key2 = ConnectionKey::new(IpAddress::Ipv4([10, 0, 0, 1]), 12345, IpAddress::Ipv4([192, 168, 1, 1]), 80);
        assert_eq!(key1.normalize(), key2.normalize());
    }

    #[test]
    fn test_packet_analyzer_creation() {
        let config = AnalyzerConfig::default();
        let analyzer = PacketAnalyzer::new(config);
        assert_eq!(analyzer.packets_analyzed, 0);
        assert_eq!(analyzer.get_stats().total_packets, 0);
    }

    #[test]
    fn test_analyze_empty_packets() {
        let config = AnalyzerConfig::default();
        let mut analyzer = PacketAnalyzer::new(config);
        let result = analyzer.analyze_packets(&[]).unwrap();
        assert_eq!(result.packets_analyzed, 0);
        assert_eq!(result.stats.total_packets, 0);
    }

    #[test]
    fn test_unusual_flag_detection() {
        let analyzer = PacketAnalyzer::new(AnalyzerConfig::default());
        assert!(analyzer.is_unusual_flag_combination(0x03));
        assert!(analyzer.is_unusual_flag_combination(0x06));
        assert!(!analyzer.is_unusual_flag_combination(0x02));
        assert!(!analyzer.is_unusual_flag_combination(0x10));
    }

    #[test]
    fn test_packet_analysis() {
        let data = vec![
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
            0x08, 0x00,
        ];
        let packet = Packet::from_bytes(&data).unwrap();
        let analysis = analyze_packet(&packet);
        assert!(analysis.has_ethernet);
        assert!(!analysis.has_ipv4);
        assert_eq!(analysis.size, 14);
    }

    #[test]
    fn test_severity_clone() {
        let severity = Severity::High;
        let cloned = severity.clone();
        assert_eq!(severity, cloned);
    }

    #[test]
    fn test_pattern_type_clone() {
        let pattern = PatternType::PortScan;
        let cloned = pattern.clone();
        assert_eq!(pattern, cloned);
    }

    #[test]
    fn test_ip_address_to_string() {
        let ipv4 = IpAddress::Ipv4([192, 168, 1, 1]);
        assert_eq!(ipv4.to_string(), "192.168.1.1");

        let ipv6 = IpAddress::Ipv6(Ipv6Address::new([0u8; 16]));
        assert_eq!(ipv6.to_string(), "::");
    }
}
