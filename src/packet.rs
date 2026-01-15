use byteorder::{BigEndian, ReadBytesExt};
use std::fmt;
use std::io::Cursor;

use crate::error::{PacketError, Result};

/// Ethernet header structure (14 bytes)
#[derive(Debug, Clone, PartialEq)]
pub struct EthernetHeader {
    pub destination_mac: [u8; 6],
    pub source_mac: [u8; 6],
    pub ether_type: u16,
}

impl EthernetHeader {
    pub const HEADER_SIZE: usize = 14;

    pub fn from_bytes(data: &[u8]) -> Result<(Self, &[u8])> {
        if data.len() < Self::HEADER_SIZE {
            return Err(PacketError::InsufficientData {
                expected: Self::HEADER_SIZE,
                actual: data.len(),
            }
            .into());
        }

        let destination_mac: [u8; 6] = data[0..6].try_into().unwrap();
        let source_mac: [u8; 6] = data[6..12].try_into().unwrap();
        let ether_type = u16::from_be_bytes([data[12], data[13]]);

        let header = EthernetHeader {
            destination_mac,
            source_mac,
            ether_type,
        };

        Ok((header, &data[Self::HEADER_SIZE..]))
    }

    pub fn mac_to_string(mac: &[u8; 6]) -> String {
        format!(
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
        )
    }
}

impl fmt::Display for EthernetHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Ethernet: {} -> {} (Type: 0x{:04x})",
            Self::mac_to_string(&self.source_mac),
            Self::mac_to_string(&self.destination_mac),
            self.ether_type
        )
    }
}

/// IP protocol types
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpProtocol {
    Icmp = 1,
    Tcp = 6,
    Udp = 17,
    Unknown(u8),
}

impl From<u8> for IpProtocol {
    fn from(value: u8) -> Self {
        match value {
            1 => IpProtocol::Icmp,
            6 => IpProtocol::Tcp,
            17 => IpProtocol::Udp,
            other => IpProtocol::Unknown(other),
        }
    }
}

impl fmt::Display for IpProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IpProtocol::Icmp => write!(f, "ICMP"),
            IpProtocol::Tcp => write!(f, "TCP"),
            IpProtocol::Udp => write!(f, "UDP"),
            IpProtocol::Unknown(n) => write!(f, "Unknown({})", n),
        }
    }
}

/// IPv4 header structure
#[derive(Debug, Clone, PartialEq)]
pub struct Ipv4Header {
    pub version: u8,
    pub ihl: u8,
    pub dscp: u8,
    pub ecn: u8,
    pub total_length: u16,
    pub identification: u16,
    pub flags: u8,
    pub fragment_offset: u16,
    pub ttl: u8,
    pub protocol: IpProtocol,
    pub header_checksum: u16,
    pub source_ip: [u8; 4],
    pub destination_ip: [u8; 4],
}

impl Ipv4Header {
    pub const MIN_HEADER_SIZE: usize = 20;

    pub fn from_bytes(data: &[u8]) -> Result<(Self, &[u8])> {
        if data.len() < Self::MIN_HEADER_SIZE {
            return Err(PacketError::InsufficientData {
                expected: Self::MIN_HEADER_SIZE,
                actual: data.len(),
            }
            .into());
        }

        let version = (data[0] >> 4) & 0x0F;
        if version != 4 {
            return Err(PacketError::InvalidIpVersion(version).into());
        }

        let ihl = data[0] & 0x0F;
        let header_length = (ihl as usize) * 4;

        if header_length < Self::MIN_HEADER_SIZE {
            return Err(PacketError::InvalidIpHeaderLength(ihl).into());
        }

        if data.len() < header_length {
            return Err(PacketError::InsufficientData {
                expected: header_length,
                actual: data.len(),
            }
            .into());
        }

        let dscp = (data[1] >> 2) & 0x3F;
        let ecn = data[1] & 0x03;
        let total_length = u16::from_be_bytes([data[2], data[3]]);
        let identification = u16::from_be_bytes([data[4], data[5]]);
        let flags = (data[6] >> 5) & 0x07;
        let fragment_offset = u16::from_be_bytes([data[6], data[7]]) & 0x1FFF;
        let ttl = data[8];
        let protocol = IpProtocol::from(data[9]);
        let header_checksum = u16::from_be_bytes([data[10], data[11]]);
        let source_ip: [u8; 4] = data[12..16].try_into().unwrap();
        let destination_ip: [u8; 4] = data[16..20].try_into().unwrap();

        let header = Ipv4Header {
            version,
            ihl,
            dscp,
            ecn,
            total_length,
            identification,
            flags,
            fragment_offset,
            ttl,
            protocol,
            header_checksum,
            source_ip,
            destination_ip,
        };

        Ok((header, &data[header_length..]))
    }

    pub fn ip_to_string(ip: &[u8; 4]) -> String {
        format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
    }

    pub fn verify_checksum(&self, header_bytes: &[u8]) -> bool {
        let mut sum: u32 = 0;
        for i in (0..header_bytes.len()).step_by(2) {
            if i + 1 < header_bytes.len() {
                sum += u16::from_be_bytes([header_bytes[i], header_bytes[i + 1]]) as u32;
            }
        }

        while (sum & 0xFFFF0000) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }

        let calculated = !(sum as u16);
        calculated == self.header_checksum || self.header_checksum == 0
    }
}

impl fmt::Display for Ipv4Header {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "IPv4: {} -> {} (Proto: {}, TTL: {}, Len: {})",
            Self::ip_to_string(&self.source_ip),
            Self::ip_to_string(&self.destination_ip),
            self.protocol,
            self.ttl,
            self.total_length
        )
    }
}

/// IPv6 address (16 bytes)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ipv6Address {
    pub octets: [u8; 16],
}

impl Ipv6Address {
    pub fn new(octets: [u8; 16]) -> Self {
        Ipv6Address { octets }
    }

    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        if data.len() < 16 {
            return Err(PacketError::InsufficientData {
                expected: 16,
                actual: data.len(),
            }
            .into());
        }
        let octets: [u8; 16] = data[0..16].try_into().unwrap();
        Ok(Ipv6Address { octets })
    }

    pub fn to_compressed_string(&self) -> String {
        let mut groups: [u16; 8] = [0; 8];
        for i in 0..8 {
            groups[i] = u16::from_be_bytes([self.octets[i * 2], self.octets[i * 2 + 1]]);
        }

        let mut best_start: Option<usize> = None;
        let mut best_len: usize = 0;
        let mut cur_start: Option<usize> = None;
        let mut cur_len: usize = 0;

        for i in 0..8 {
            if groups[i] == 0 {
                if cur_start.is_none() {
                    cur_start = Some(i);
                }
                cur_len += 1;
            } else {
                if cur_len > best_len {
                    best_start = cur_start;
                    best_len = cur_len;
                }
                cur_start = None;
                cur_len = 0;
            }
        }
        if cur_len > best_len {
            best_start = cur_start;
            best_len = cur_len;
        }

        let mut result = String::new();
        let mut i = 0;
        while i < 8 {
            if Some(i) == best_start && best_len > 0 {
                if i == 0 {
                    result.push(':');
                } else {
                    result.push(':');
                }
                i += best_len;
                if i < 8 {
                    result.push(':');
                }
            } else {
                if i > 0 && result.ends_with(':') && !result.ends_with("::") {
                    result.push(':');
                }
                result.push_str(&format!("{:x}", groups[i]));
                i += 1;
            }
        }

        if result.is_empty() {
            return "::".to_string();
        }

        result
    }
}

impl fmt::Display for Ipv6Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_compressed_string())
    }
}

/// IPv6 header structure (40 bytes fixed header)
#[derive(Debug, Clone, PartialEq)]
pub struct Ipv6Header {
    pub version: u8,
    pub traffic_class: u8,
    pub flow_label: u32,
    pub payload_length: u16,
    pub next_header: IpProtocol,
    pub hop_limit: u8,
    pub source_ip: Ipv6Address,
    pub destination_ip: Ipv6Address,
}

impl Ipv6Header {
    pub const HEADER_SIZE: usize = 40;

    pub fn from_bytes(data: &[u8]) -> Result<(Self, &[u8])> {
        if data.len() < Self::HEADER_SIZE {
            return Err(PacketError::InsufficientData {
                expected: Self::HEADER_SIZE,
                actual: data.len(),
            }
            .into());
        }

        let version = (data[0] >> 4) & 0x0F;
        if version != 6 {
            return Err(PacketError::InvalidIpVersion(version).into());
        }

        let traffic_class = ((data[0] & 0x0F) << 4) | ((data[1] >> 4) & 0x0F);
        let flow_label = ((data[1] as u32) & 0x0F) << 16
            | ((data[2] as u32) << 8)
            | (data[3] as u32);
        let payload_length = u16::from_be_bytes([data[4], data[5]]);
        let next_header = IpProtocol::from(data[6]);
        let hop_limit = data[7];

        let source_ip = Ipv6Address::from_bytes(&data[8..24])?;
        let destination_ip = Ipv6Address::from_bytes(&data[24..40])?;

        let header = Ipv6Header {
            version,
            traffic_class,
            flow_label,
            payload_length,
            next_header,
            hop_limit,
            source_ip,
            destination_ip,
        };

        Ok((header, &data[Self::HEADER_SIZE..]))
    }
}

impl fmt::Display for Ipv6Header {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "IPv6: {} -> {} (Proto: {}, Hop Limit: {}, Payload Len: {})",
            self.source_ip,
            self.destination_ip,
            self.next_header,
            self.hop_limit,
            self.payload_length
        )
    }
}

/// TCP header structure
#[derive(Debug, Clone, PartialEq)]
pub struct TcpHeader {
    pub source_port: u16,
    pub destination_port: u16,
    pub sequence_number: u32,
    pub acknowledgment_number: u32,
    pub data_offset: u8,
    pub flags: u8,
    pub window_size: u16,
    pub checksum: u16,
    pub urgent_pointer: u16,
}

impl TcpHeader {
    pub const HEADER_SIZE: usize = 20;

    pub fn from_bytes(data: &[u8]) -> Result<(Self, &[u8])> {
        if data.len() < Self::HEADER_SIZE {
            return Err(PacketError::InsufficientData {
                expected: Self::HEADER_SIZE,
                actual: data.len(),
            }
            .into());
        }

        let mut cursor = Cursor::new(data);
        let source_port = cursor.read_u16::<BigEndian>()?;
        let destination_port = cursor.read_u16::<BigEndian>()?;
        let sequence_number = cursor.read_u32::<BigEndian>()?;
        let acknowledgment_number = cursor.read_u32::<BigEndian>()?;
        let data_offset_and_flags = cursor.read_u16::<BigEndian>()?;
        let data_offset = ((data_offset_and_flags >> 12) & 0x0F) as u8;
        let flags = (data_offset_and_flags & 0x1FF) as u8;
        let window_size = cursor.read_u16::<BigEndian>()?;
        let checksum = cursor.read_u16::<BigEndian>()?;
        let urgent_pointer = cursor.read_u16::<BigEndian>()?;

        let header_length = (data_offset as usize) * 4;
        let remaining = if data.len() > header_length {
            &data[header_length..]
        } else {
            &[]
        };

        let header = TcpHeader {
            source_port,
            destination_port,
            sequence_number,
            acknowledgment_number,
            data_offset,
            flags,
            window_size,
            checksum,
            urgent_pointer,
        };

        Ok((header, remaining))
    }

    pub fn flags_to_string(flags: u8) -> String {
        let mut result = Vec::new();
        if flags & 0x01 != 0 {
            result.push("FIN");
        }
        if flags & 0x02 != 0 {
            result.push("SYN");
        }
        if flags & 0x04 != 0 {
            result.push("RST");
        }
        if flags & 0x08 != 0 {
            result.push("PSH");
        }
        if flags & 0x10 != 0 {
            result.push("ACK");
        }
        if flags & 0x20 != 0 {
            result.push("URG");
        }
        result.join(", ")
    }
}

impl fmt::Display for TcpHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "TCP: {} -> {} (Flags: {}, Seq: {}, Ack: {})",
            self.source_port,
            self.destination_port,
            Self::flags_to_string(self.flags),
            self.sequence_number,
            self.acknowledgment_number
        )
    }
}

/// UDP header structure
#[derive(Debug, Clone, PartialEq)]
pub struct UdpHeader {
    pub source_port: u16,
    pub destination_port: u16,
    pub length: u16,
    pub checksum: u16,
}

impl UdpHeader {
    pub const HEADER_SIZE: usize = 8;

    pub fn from_bytes(data: &[u8]) -> Result<(Self, &[u8])> {
        if data.len() < Self::HEADER_SIZE {
            return Err(PacketError::InsufficientData {
                expected: Self::HEADER_SIZE,
                actual: data.len(),
            }
            .into());
        }

        let mut cursor = Cursor::new(data);
        let source_port = cursor.read_u16::<BigEndian>()?;
        let destination_port = cursor.read_u16::<BigEndian>()?;
        let length = cursor.read_u16::<BigEndian>()?;
        let checksum = cursor.read_u16::<BigEndian>()?;

        let header = UdpHeader {
            source_port,
            destination_port,
            length,
            checksum,
        };

        let remaining = &data[Self::HEADER_SIZE..];
        Ok((header, remaining))
    }
}

impl fmt::Display for UdpHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "UDP: {} -> {} (Len: {})",
            self.source_port, self.destination_port, self.length
        )
    }
}

/// Represents a fully parsed network packet
#[derive(Debug, Clone, PartialEq)]
pub struct Packet {
    pub raw_data: Vec<u8>,
    pub ethernet: Option<EthernetHeader>,
    pub ipv4: Option<Ipv4Header>,
    pub ipv6: Option<Ipv6Header>,
    pub tcp: Option<TcpHeader>,
    pub udp: Option<UdpHeader>,
    pub payload: Vec<u8>,
}

impl Packet {
    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        if data.is_empty() {
            return Err(PacketError::InvalidPacketSize("empty packet".to_string()).into());
        }

        let max_packet_size = 65535;
        if data.len() > max_packet_size {
            return Err(PacketError::InvalidPacketSize(format!(
                "packet exceeds maximum size of {} bytes",
                max_packet_size
            ))
            .into());
        }

        let raw_data = data.to_vec();
        let mut packet = Packet {
            raw_data: raw_data.clone(),
            ethernet: None,
            ipv4: None,
            ipv6: None,
            tcp: None,
            udp: None,
            payload: Vec::new(),
        };

        let mut remaining = data;

        if let Ok((ethernet, rest)) = EthernetHeader::from_bytes(remaining) {
            packet.ethernet = Some(ethernet);
            remaining = rest;

            match ethernet.ether_type {
                0x0800 => {
                    if let Ok((ipv4, rest)) = Ipv4Header::from_bytes(remaining) {
                        packet.ipv4 = Some(ipv4.clone());
                        remaining = rest;

                        match ipv4.protocol {
                            IpProtocol::Tcp => {
                                if let Ok((tcp, payload)) = TcpHeader::from_bytes(remaining) {
                                    packet.tcp = Some(tcp);
                                    packet.payload = payload.to_vec();
                                }
                            }
                            IpProtocol::Udp => {
                                if let Ok((udp, payload)) = UdpHeader::from_bytes(remaining) {
                                    packet.udp = Some(udp);
                                    packet.payload = payload.to_vec();
                                }
                            }
                            _ => {
                                packet.payload = remaining.to_vec();
                            }
                        }
                    }
                }
                0x86DD => {
                    if let Ok((ipv6, rest)) = Ipv6Header::from_bytes(remaining) {
                        packet.ipv6 = Some(ipv6.clone());
                        remaining = rest;

                        match ipv6.next_header {
                            IpProtocol::Tcp => {
                                if let Ok((tcp, payload)) = TcpHeader::from_bytes(remaining) {
                                    packet.tcp = Some(tcp);
                                    packet.payload = payload.to_vec();
                                }
                            }
                            IpProtocol::Udp => {
                                if let Ok((udp, payload)) = UdpHeader::from_bytes(remaining) {
                                    packet.udp = Some(udp);
                                    packet.payload = payload.to_vec();
                                }
                            }
                            _ => {
                                packet.payload = remaining.to_vec();
                            }
                        }
                    }
                }
                _ => {
                    packet.payload = remaining.to_vec();
                }
            }
        } else {
            packet.payload = data.to_vec();
        }

        Ok(packet)
    }

    pub fn size(&self) -> usize {
        self.raw_data.len()
    }

    pub fn protocol_summary(&self) -> String {
        let mut parts = Vec::new();
        if self.ethernet.is_some() {
            parts.push("Ethernet");
        }
        if self.ipv4.is_some() {
            parts.push("IPv4");
        }
        if self.ipv6.is_some() {
            parts.push("IPv6");
        }
        if self.tcp.is_some() {
            parts.push("TCP");
        }
        if self.udp.is_some() {
            parts.push("UDP");
        }
        if parts.is_empty() {
            "Unknown".to_string()
        } else {
            parts.join(" / ")
        }
    }
}

impl fmt::Display for Packet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "Packet ({} bytes)", self.size())?;
        if let Some(ref eth) = self.ethernet {
            writeln!(f, "  {}", eth)?;
        }
        if let Some(ref ip) = self.ipv4 {
            writeln!(f, "  {}", ip)?;
        }
        if let Some(ref ip) = self.ipv6 {
            writeln!(f, "  {}", ip)?;
        }
        if let Some(ref tcp) = self.tcp {
            writeln!(f, "  {}", tcp)?;
        }
        if let Some(ref udp) = self.udp {
            writeln!(f, "  {}", udp)?;
        }
        writeln!(f, "  Payload: {} bytes", self.payload.len())?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ethernet_header_parsing() {
        let data = [
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
            0x08, 0x00,
        ];
        let (header, remaining) = EthernetHeader::from_bytes(&data).unwrap();
        assert_eq!(header.destination_mac, [0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
        assert_eq!(header.source_mac, [0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        assert_eq!(header.ether_type, 0x0800);
        assert!(remaining.is_empty());
    }

    #[test]
    fn test_ipv4_header_parsing() {
        let data = [
            0x45, 0x00, 0x00, 0x28,
            0x00, 0x01, 0x00, 0x00,
            0x40, 0x06, 0x00, 0x00,
            0xc0, 0xa8, 0x01, 0x01,
            0xc0, 0xa8, 0x01, 0x02,
        ];
        let (header, remaining) = Ipv4Header::from_bytes(&data).unwrap();
        assert_eq!(header.version, 4);
        assert_eq!(header.ihl, 5);
        assert_eq!(header.protocol, IpProtocol::Tcp);
        assert_eq!(header.ttl, 64);
        assert!(remaining.is_empty());
    }

    #[test]
    fn test_ipv6_header_parsing() {
        let mut data = vec![
            0x60, 0x00, 0x00, 0x00,
            0x00, 0x20, 0x06, 0x40,
        ];
        data.extend_from_slice(&[
            0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
        ]);
        data.extend_from_slice(&[
            0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
        ]);

        let (header, remaining) = Ipv6Header::from_bytes(&data).unwrap();
        assert_eq!(header.version, 6);
        assert_eq!(header.traffic_class, 0);
        assert_eq!(header.flow_label, 0);
        assert_eq!(header.payload_length, 32);
        assert_eq!(header.next_header, IpProtocol::Tcp);
        assert_eq!(header.hop_limit, 64);
        assert!(remaining.is_empty());
    }

    #[test]
    fn test_ipv6_address_compression() {
        let mut octets = [0u8; 16];
        octets[0] = 0x20;
        octets[1] = 0x01;
        octets[14] = 0x00;
        octets[15] = 0x01;
        let addr = Ipv6Address::new(octets);
        let s = addr.to_compressed_string();
        assert!(s.contains("::"));
    }

    #[test]
    fn test_ipv6_address_all_zeros() {
        let addr = Ipv6Address::new([0u8; 16]);
        assert_eq!(addr.to_compressed_string(), "::");
    }

    #[test]
    fn test_ipv6_address_display() {
        let mut octets = [0u8; 16];
        octets[0] = 0xfe;
        octets[1] = 0x80;
        octets[2] = 0x00;
        octets[3] = 0x00;
        octets[14] = 0x00;
        octets[15] = 0x01;
        let addr = Ipv6Address::new(octets);
        let s = format!("{}", addr);
        assert!(!s.is_empty());
    }

    #[test]
    fn test_packet_from_bytes() {
        let mut data = vec![
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
            0x08, 0x00,
        ];
        data.extend_from_slice(&[
            0x45, 0x00, 0x00, 0x28,
            0x00, 0x01, 0x00, 0x00,
            0x40, 0x06, 0x00, 0x00,
            0xc0, 0xa8, 0x01, 0x01,
            0xc0, 0xa8, 0x01, 0x02,
        ]);
        data.extend_from_slice(&[
            0x00, 0x50, 0x00, 0x35,
            0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
            0x50, 0x02, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        ]);

        let packet = Packet::from_bytes(&data).unwrap();
        assert!(packet.ethernet.is_some());
        assert!(packet.ipv4.is_some());
        assert!(packet.tcp.is_some());
        assert_eq!(packet.protocol_summary(), "Ethernet / IPv4 / TCP");
    }

    #[test]
    fn test_ipv6_packet_from_bytes() {
        let mut data = vec![
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
            0x86, 0xDD,
        ];
        data.extend_from_slice(&[
            0x60, 0x00, 0x00, 0x00,
            0x00, 0x20, 0x06, 0x40,
        ]);
        data.extend_from_slice(&[
            0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
        ]);
        data.extend_from_slice(&[
            0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
        ]);
        data.extend_from_slice(&[
            0x00, 0x50, 0x00, 0x35,
            0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
            0x50, 0x02, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        ]);

        let packet = Packet::from_bytes(&data).unwrap();
        assert!(packet.ethernet.is_some());
        assert!(packet.ipv6.is_some());
        assert!(packet.tcp.is_some());
        assert_eq!(packet.protocol_summary(), "Ethernet / IPv6 / TCP");
    }

    #[test]
    fn test_ipv6_udp_packet() {
        let mut data = vec![
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
            0x86, 0xDD,
        ];
        data.extend_from_slice(&[
            0x60, 0x00, 0x00, 0x00,
            0x00, 0x08, 0x11, 0x40,
        ]);
        data.extend_from_slice(&[
            0xfe, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
        ]);
        data.extend_from_slice(&[
            0xfe, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
        ]);
        data.extend_from_slice(&[
            0x00, 0x35, 0x00, 0x35,
            0x00, 0x08, 0x00, 0x00,
        ]);

        let packet = Packet::from_bytes(&data).unwrap();
        assert!(packet.ethernet.is_some());
        assert!(packet.ipv6.is_some());
        assert!(packet.udp.is_some());
        assert_eq!(packet.protocol_summary(), "Ethernet / IPv6 / UDP");
    }

    #[test]
    fn test_insufficient_data_error() {
        let data = [0x00, 0x01, 0x02];
        let result = EthernetHeader::from_bytes(&data);
        assert!(result.is_err());
    }

    #[test]
    fn test_invalid_ip_version() {
        let data = [0x65, 0x00, 0x00, 0x28];
        let result = Ipv4Header::from_bytes(&data);
        assert!(result.is_err());
    }

    #[test]
    fn test_invalid_ipv6_version() {
        let data = [
            0x40, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x06, 0x40,
        ];
        let result = Ipv6Header::from_bytes(&data);
        assert!(result.is_err());
    }

    #[test]
    fn test_mac_to_string() {
        let mac = [0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e];
        let result = EthernetHeader::mac_to_string(&mac);
        assert_eq!(result, "00:1a:2b:3c:4d:5e");
    }

    #[test]
    fn test_ip_to_string() {
        let ip = [192, 168, 1, 1];
        let result = Ipv4Header::ip_to_string(&ip);
        assert_eq!(result, "192.168.1.1");
    }
}
