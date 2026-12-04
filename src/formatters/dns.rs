use std::net::{Ipv4Addr, Ipv6Addr};

use crate::errors::{Result, RustyAdError};

// ── DNS_RECORD_TYPE — [MS-DNSP] section 2.2.2.1.1 ───────────────────

pub const DNS_TYPE_A: u16 = 0x0001;
pub const DNS_TYPE_NS: u16 = 0x0002;
pub const DNS_TYPE_CNAME: u16 = 0x0005;
pub const DNS_TYPE_SOA: u16 = 0x0006;
pub const DNS_TYPE_PTR: u16 = 0x000C;
pub const DNS_TYPE_MX: u16 = 0x000F;
pub const DNS_TYPE_TXT: u16 = 0x0010;
pub const DNS_TYPE_AAAA: u16 = 0x001C;
pub const DNS_TYPE_SRV: u16 = 0x0021;

pub fn type_name(t: u16) -> Option<&'static str> {
    match t {
        DNS_TYPE_A => Some("A"),
        DNS_TYPE_NS => Some("NS"),
        DNS_TYPE_CNAME => Some("CNAME"),
        DNS_TYPE_SOA => Some("SOA"),
        DNS_TYPE_PTR => Some("PTR"),
        DNS_TYPE_MX => Some("MX"),
        DNS_TYPE_TXT => Some("TXT"),
        DNS_TYPE_AAAA => Some("AAAA"),
        DNS_TYPE_SRV => Some("SRV"),
        _ => None,
    }
}

pub fn type_code(name: &str) -> Option<u16> {
    match name {
        "A" => Some(DNS_TYPE_A),
        "NS" => Some(DNS_TYPE_NS),
        "CNAME" => Some(DNS_TYPE_CNAME),
        "SOA" => Some(DNS_TYPE_SOA),
        "PTR" => Some(DNS_TYPE_PTR),
        "MX" => Some(DNS_TYPE_MX),
        "TXT" => Some(DNS_TYPE_TXT),
        "AAAA" => Some(DNS_TYPE_AAAA),
        "SRV" => Some(DNS_TYPE_SRV),
        _ => None,
    }
}

// ── dnsRecord — [MS-DNSP] section 2.3.2.2 ───────────────────────────

/// Parsed DNS record from AD's dnsRecord attribute.
#[derive(Debug, Clone)]
pub struct DnsRecord {
    pub data_length: u16,
    pub record_type: u16,
    pub version: u8,
    pub rank: u8,
    pub flags: u16,
    pub serial: u32,
    pub ttl: u32,
    pub reserved: u32,
    pub timestamp: u32,
    pub data: Vec<u8>,
}

impl DnsRecord {
    pub fn parse(raw: &[u8]) -> Result<Self> {
        if raw.len() < 24 {
            return Err(RustyAdError::Parse("DNS record too short".into()));
        }
        let data_length = u16::from_le_bytes([raw[0], raw[1]]);
        let record_type = u16::from_le_bytes([raw[2], raw[3]]);
        let version = raw[4];
        let rank = raw[5];
        let flags = u16::from_le_bytes([raw[6], raw[7]]);
        let serial = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
        let ttl = u32::from_be_bytes([raw[12], raw[13], raw[14], raw[15]]);
        let reserved = u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]);
        let timestamp = u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]);
        let data = raw[24..].to_vec();

        Ok(Self {
            data_length,
            record_type,
            version,
            rank,
            flags,
            serial,
            ttl,
            reserved,
            timestamp,
            data,
        })
    }

    pub fn type_name(&self) -> String {
        type_name(self.record_type)
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("UNKNOWN({})", self.record_type))
    }

    pub fn data_string(&self) -> String {
        match self.record_type {
            DNS_TYPE_A if self.data.len() >= 4 => {
                Ipv4Addr::new(self.data[0], self.data[1], self.data[2], self.data[3]).to_string()
            }
            DNS_TYPE_AAAA if self.data.len() >= 16 => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&self.data[..16]);
                Ipv6Addr::from(octets).to_string()
            }
            DNS_TYPE_NS | DNS_TYPE_CNAME | DNS_TYPE_PTR => {
                parse_dns_count_name(&self.data).unwrap_or_else(|| hex::encode(&self.data))
            }
            DNS_TYPE_MX => {
                if self.data.len() >= 2 {
                    let _pref = u16::from_be_bytes([self.data[0], self.data[1]]);
                    parse_dns_count_name(&self.data[2..])
                        .unwrap_or_else(|| hex::encode(&self.data))
                } else {
                    hex::encode(&self.data)
                }
            }
            DNS_TYPE_SRV => {
                if self.data.len() >= 6 {
                    let priority = u16::from_be_bytes([self.data[0], self.data[1]]);
                    let weight = u16::from_be_bytes([self.data[2], self.data[3]]);
                    let port = u16::from_be_bytes([self.data[4], self.data[5]]);
                    let target = parse_dns_count_name(&self.data[6..])
                        .unwrap_or_else(|| "?".into());
                    format!("{}:{} (pri={}, w={})", target, port, priority, weight)
                } else {
                    hex::encode(&self.data)
                }
            }
            DNS_TYPE_TXT => {
                if !self.data.is_empty() {
                    let len = self.data[0] as usize;
                    if self.data.len() > len {
                        String::from_utf8_lossy(&self.data[1..1 + len]).to_string()
                    } else {
                        hex::encode(&self.data)
                    }
                } else {
                    String::new()
                }
            }
            _ => hex::encode(&self.data),
        }
    }

    /// Serialize back to binary (for writing records).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(24 + self.data.len());
        buf.extend_from_slice(&(self.data.len() as u16).to_le_bytes());
        buf.extend_from_slice(&self.record_type.to_le_bytes());
        buf.push(self.version);
        buf.push(self.rank);
        buf.extend_from_slice(&self.flags.to_le_bytes());
        buf.extend_from_slice(&self.serial.to_le_bytes());
        buf.extend_from_slice(&self.ttl.to_be_bytes());
        buf.extend_from_slice(&self.reserved.to_le_bytes());
        buf.extend_from_slice(&self.timestamp.to_le_bytes());
        buf.extend_from_slice(&self.data);
        buf
    }
}

/// Parse a DNS_COUNT_NAME structure: length byte, label-count byte, then label data.
fn parse_dns_count_name(data: &[u8]) -> Option<String> {
    if data.len() < 2 {
        return None;
    }
    let _length = data[0] as usize;
    let label_count = data[1] as usize;
    let mut idx = 2;
    let mut labels = Vec::new();
    for _ in 0..label_count {
        if idx >= data.len() {
            break;
        }
        let len = data[idx] as usize;
        idx += 1;
        if idx + len > data.len() {
            break;
        }
        labels.push(String::from_utf8_lossy(&data[idx..idx + len]).to_string());
        idx += len;
    }
    Some(labels.join("."))
}
