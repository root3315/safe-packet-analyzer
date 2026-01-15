use thiserror::Error;

/// Errors that can occur during packet parsing and analysis
#[derive(Error, Debug, Clone, PartialEq)]
pub enum PacketError {
    #[error("insufficient data: expected {expected} bytes, got {actual}")]
    InsufficientData { expected: usize, actual: usize },

    #[error("invalid ethernet header: {0}")]
    InvalidEthernetHeader(String),

    #[error("invalid IP version: {0}")]
    InvalidIpVersion(u8),

    #[error("invalid IP header length: {0}")]
    InvalidIpHeaderLength(u8),

    #[error("unsupported IP protocol: {0}")]
    UnsupportedIpProtocol(u8),

    #[error("invalid port number: {0}")]
    InvalidPortNumber(u16),

    #[error("checksum mismatch: expected {expected}, got {actual}")]
    ChecksumMismatch { expected: u16, actual: u16 },

    #[error("invalid packet size: {0}")]
    InvalidPacketSize(String),

    #[error("malformed packet: {0}")]
    MalformedPacket(String),
}

/// Errors that can occur during packet analysis
#[derive(Error, Debug, Clone, PartialEq)]
pub enum AnalysisError {
    #[error("analysis failed: {0}")]
    AnalysisFailed(String),

    #[error("pattern not found: {0}")]
    PatternNotFound(String),

    #[error("buffer overflow prevented: attempted allocation of {requested} bytes")]
    BufferOverflowPrevented { requested: usize },

    #[error("invalid analysis configuration: {0}")]
    InvalidConfiguration(String),

    #[error("analysis timeout exceeded")]
    TimeoutExceeded,

    #[error("resource limit exceeded: {0}")]
    ResourceLimitExceeded(String),
}

/// Errors related to file I/O operations
#[derive(Error, Debug, Clone, PartialEq)]
pub enum IoError {
    #[error("file not found: {0}")]
    FileNotFound(String),

    #[error("permission denied: {0}")]
    PermissionDenied(String),

    #[error("invalid file format: {0}")]
    InvalidFileFormat(String),

    #[error("read error: {0}")]
    ReadError(String),

    #[error("write error: {0}")]
    WriteError(String),
}

/// Combined error type for the packet analyzer
#[derive(Error, Debug)]
pub enum AnalyzerError {
    #[error("packet error: {0}")]
    Packet(#[from] PacketError),

    #[error("analysis error: {0}")]
    Analysis(#[from] AnalysisError),

    #[error("I/O error: {0}")]
    Io(#[from] IoError),

    #[error("internal error: {0}")]
    Internal(String),
}

impl From<std::io::Error> for AnalyzerError {
    fn from(err: std::io::Error) -> Self {
        AnalyzerError::Io(match err.kind() {
            std::io::ErrorKind::NotFound => IoError::FileNotFound(err.to_string()),
            std::io::ErrorKind::PermissionDenied => IoError::PermissionDenied(err.to_string()),
            _ => IoError::ReadError(err.to_string()),
        })
    }
}

pub type Result<T> = std::result::Result<T, AnalyzerError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_packet_error_display() {
        let err = PacketError::InsufficientData {
            expected: 14,
            actual: 10,
        };
        assert_eq!(
            format!("{}", err),
            "insufficient data: expected 14 bytes, got 10"
        );
    }

    #[test]
    fn test_analysis_error_display() {
        let err = AnalysisError::BufferOverflowPrevented { requested: 1024 };
        assert_eq!(
            format!("{}", err),
            "buffer overflow prevented: attempted allocation of 1024 bytes"
        );
    }

    #[test]
    fn test_io_error_display() {
        let err = IoError::FileNotFound("/tmp/test.pcap".to_string());
        assert_eq!(format!("{}", err), "file not found: /tmp/test.pcap");
    }

    #[test]
    fn test_analyzer_error_from_packet_error() {
        let packet_err = PacketError::InsufficientData {
            expected: 20,
            actual: 10,
        };
        let analyzer_err: AnalyzerError = packet_err.into();
        assert!(matches!(analyzer_err, AnalyzerError::Packet(_)));
    }
}
