use crate::errors::{Result, RustyAdError};
use md4::{Digest, Md4};

// ── MSDS_MANAGEDPASSWORD_BLOB ────────────────────────────────────────

/// Parsed gMSA managed password blob.
#[derive(Debug)]
pub struct GmsaPasswordBlob {
    pub current_password: Vec<u8>,
    pub previous_password: Vec<u8>,
}

impl GmsaPasswordBlob {
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() < 16 {
            return Err(RustyAdError::Parse("gMSA blob too short".into()));
        }
        let _version = u16::from_le_bytes([data[0], data[1]]);
        let _reserved = u16::from_le_bytes([data[2], data[3]]);
        let _length = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
        let current_offset = u16::from_le_bytes([data[8], data[9]]) as usize;
        let previous_offset = u16::from_le_bytes([data[10], data[11]]) as usize;
        let query_offset = u16::from_le_bytes([data[12], data[13]]) as usize;

        let current_end = if previous_offset > 0 {
            previous_offset
        } else {
            query_offset
        };
        let current_password = strip_null_terminator(&data[current_offset..current_end]);

        let previous_password = if previous_offset > 0 {
            strip_null_terminator(&data[previous_offset..query_offset])
        } else {
            Vec::new()
        };

        Ok(Self {
            current_password,
            previous_password,
        })
    }

    pub fn nt_hash(&self) -> String {
        let mut hasher = Md4::new();
        hasher.update(&self.current_password);
        hex::encode(hasher.finalize())
    }
}

fn strip_null_terminator(buf: &[u8]) -> Vec<u8> {
    if buf.len() >= 2 && buf[buf.len() - 2..] == [0x00, 0x00] {
        buf[..buf.len() - 2].to_vec()
    } else {
        buf.to_vec()
    }
}

// ── KeyCredentialLink ────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum KeyCredEntryId {
    KeyId = 0x01,
    KeyHash = 0x02,
    KeyMaterial = 0x03,
    KeyUsage = 0x04,
    KeySource = 0x05,
    DeviceId = 0x06,
    CustomKeyInfo = 0x07,
    LastLogon = 0x08,
    CreationTime = 0x09,
}

impl KeyCredEntryId {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x01 => Some(Self::KeyId),
            0x02 => Some(Self::KeyHash),
            0x03 => Some(Self::KeyMaterial),
            0x04 => Some(Self::KeyUsage),
            0x05 => Some(Self::KeySource),
            0x06 => Some(Self::DeviceId),
            0x07 => Some(Self::CustomKeyInfo),
            0x08 => Some(Self::LastLogon),
            0x09 => Some(Self::CreationTime),
            _ => None,
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Self::KeyId => "KeyID",
            Self::KeyHash => "KeyHash",
            Self::KeyMaterial => "KeyMaterial",
            Self::KeyUsage => "KeyUsage",
            Self::KeySource => "KeySource",
            Self::DeviceId => "DeviceId",
            Self::CustomKeyInfo => "CustomKeyInformation",
            Self::LastLogon => "KeyApproximateLastLogonTimeStamp",
            Self::CreationTime => "KeyCreationTime",
        }
    }
}

#[derive(Debug)]
pub struct KeyCredEntry {
    pub id: u8,
    pub value: Vec<u8>,
}

/// Parse a KeyCredentialLink blob (version 0x200 + entries).
pub fn parse_key_credential_link(data: &[u8]) -> Result<Vec<KeyCredEntry>> {
    if data.len() < 4 {
        return Err(RustyAdError::Parse("KeyCredentialLink blob too short".into()));
    }
    let _version = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    let mut entries = Vec::new();
    let mut offset = 4;
    while offset + 3 <= data.len() {
        let length = u16::from_le_bytes([data[offset], data[offset + 1]]) as usize;
        let identifier = data[offset + 2];
        offset += 3;
        if offset + length > data.len() {
            break;
        }
        entries.push(KeyCredEntry {
            id: identifier,
            value: data[offset..offset + length].to_vec(),
        });
        offset += length;
    }
    Ok(entries)
}
