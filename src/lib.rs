//! Safe Packet Analyzer
//!
//! A memory-safe network packet analyzer written in Rust for secure packet inspection.
//! This library provides functionality for parsing and analyzing network packets
//! including Ethernet, IPv4, IPv6, TCP, and UDP protocols.
//!
//! # Features
//!
//! - Memory-safe packet parsing using Rust's ownership model
//! - Support for Ethernet, IPv4, IPv6, TCP, and UDP protocols
//! - Connection tracking and state management
//! - Suspicious pattern detection
//! - Comprehensive error handling
//!
//! # Example
//!
//! ```
//! use safe_packet_analyzer::packet::Packet;
//! use safe_packet_analyzer::analyzer::{PacketAnalyzer, AnalyzerConfig};
//!
//! let data = vec![
//!     0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
//!     0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
//!     0x08, 0x00,
//! ];
//!
//! let packet = Packet::from_bytes(&data).unwrap();
//! println!("Parsed packet: {}", packet);
//!
//! let config = AnalyzerConfig::default();
//! let mut analyzer = PacketAnalyzer::new(config);
//! let result = analyzer.analyze_packets(&[packet]).unwrap();
//! println!("Analyzed {} packets", result.packets_analyzed);
//! ```

pub mod analyzer;
pub mod error;
pub mod packet;

pub use analyzer::{
    analyze_packet, AnalyzerConfig, AnalysisResult, AnalysisStats, ConnectionState,
    ConnectionStateValue, ConnectionKey, PacketAnalysis, PacketAnalyzer, PatternType,
    Severity, SuspiciousPattern,
};
pub use error::{AnalysisError, AnalyzerError, IoError, PacketError, Result};
pub use packet::{
    EthernetHeader, IpProtocol, Ipv4Header, Ipv6Header, Ipv6Address, Packet, TcpHeader, UdpHeader,
};

/// Library version
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Library name
pub const NAME: &str = env!("CARGO_PKG_NAME");

/// Get library information
pub fn get_info() -> String {
    format!("{} v{}", NAME, VERSION)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_library_version() {
        assert!(!VERSION.is_empty());
    }

    #[test]
    fn test_library_name() {
        assert_eq!(NAME, "safe-packet-analyzer");
    }

    #[test]
    fn test_get_info() {
        let info = get_info();
        assert!(info.contains("safe-packet-analyzer"));
        assert!(info.contains("v"));
    }

    #[test]
    fn test_module_exports() {
        let _config = AnalyzerConfig::default();
        let _analyzer = PacketAnalyzer::new(_config.clone());
        assert!(true);
    }
}
