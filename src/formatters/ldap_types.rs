/// Minimal security descriptor and ACE structures for AD LDAP operations.
/// These handle the binary wire format used in nTSecurityDescriptor and related attributes.
///
/// Reference: [MS-DTYP] sections 2.4.6 (SECURITY_DESCRIPTOR), 2.4.4 (ACL), 2.4.4.1 (ACE).

use crate::errors::{Result, RustyAdError};

// ── Helpers ─────────────────────────────────────────────────────────

fn read_u16_le(data: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([data[offset], data[offset + 1]])
}

fn read_u32_le(data: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([data[offset], data[offset + 1], data[offset + 2], data[offset + 3]])
}

fn uuid_from_bytes_le(b: &[u8]) -> uuid::Uuid {
    uuid::Uuid::from_fields(
        u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        u16::from_le_bytes([b[4], b[5]]),
        u16::from_le_bytes([b[6], b[7]]),
        &[b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]],
    )
}

fn uuid_to_bytes_le(u: &uuid::Uuid) -> [u8; 16] {
    let (d1, d2, d3, d4) = u.as_fields();
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&d1.to_le_bytes());
    out[4..6].copy_from_slice(&d2.to_le_bytes());
    out[6..8].copy_from_slice(&d3.to_le_bytes());
    out[8..16].copy_from_slice(d4);
    out
}

// ── SID ──────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Sid {
    pub revision: u8,
    pub authority: u64,
    pub sub_authorities: Vec<u32>,
}

impl Sid {
    pub fn byte_len(&self) -> usize {
        8 + self.sub_authorities.len() * 4
    }

    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        if data.len() < 8 {
            return Err(RustyAdError::Parse("SID too short".into()));
        }
        let revision = data[0];
        let sub_auth_count = data[1] as usize;
        let authority =
            u64::from_be_bytes([0, 0, data[2], data[3], data[4], data[5], data[6], data[7]]);

        if data.len() < 8 + sub_auth_count * 4 {
            return Err(RustyAdError::Parse("SID sub-authorities truncated".into()));
        }
        let mut sub_authorities = Vec::with_capacity(sub_auth_count);
        for i in 0..sub_auth_count {
            let offset = 8 + i * 4;
            sub_authorities.push(read_u32_le(data, offset));
        }

        Ok(Self {
            revision,
            authority,
            sub_authorities,
        })
    }

    pub fn from_string(s: &str) -> Result<Self> {
        let parts: Vec<&str> = s.split('-').collect();
        if parts.len() < 3 || parts[0] != "S" {
            return Err(RustyAdError::Parse(format!("Invalid SID string: {}", s)));
        }
        let revision: u8 = parts[1]
            .parse()
            .map_err(|_| RustyAdError::Parse("Bad SID revision".into()))?;
        let authority: u64 = parts[2]
            .parse()
            .map_err(|_| RustyAdError::Parse("Bad SID authority".into()))?;
        let sub_authorities: std::result::Result<Vec<u32>, _> =
            parts[3..].iter().map(|p| p.parse()).collect();
        let sub_authorities =
            sub_authorities.map_err(|_| RustyAdError::Parse("Bad SID sub-authority".into()))?;

        Ok(Self {
            revision,
            authority,
            sub_authorities,
        })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(self.byte_len());
        buf.push(self.revision);
        buf.push(self.sub_authorities.len() as u8);
        buf.extend_from_slice(&self.authority.to_be_bytes()[2..]);
        for sa in &self.sub_authorities {
            buf.extend_from_slice(&sa.to_le_bytes());
        }
        buf
    }
}

impl std::fmt::Display for Sid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "S-{}-{}", self.revision, self.authority)?;
        for sa in &self.sub_authorities {
            write!(f, "-{}", sa)?;
        }
        Ok(())
    }
}

// ── ACE types ────────────────────────────────────────────────────────

pub const ACE_TYPE_ACCESS_ALLOWED: u8 = 0x00;
pub const ACE_TYPE_ACCESS_DENIED: u8 = 0x01;
pub const ACE_TYPE_SYSTEM_AUDIT: u8 = 0x02;
pub const ACE_TYPE_ACCESS_ALLOWED_OBJECT: u8 = 0x05;
pub const ACE_TYPE_ACCESS_DENIED_OBJECT: u8 = 0x06;
pub const ACE_TYPE_SYSTEM_AUDIT_OBJECT: u8 = 0x07;
pub const ACE_TYPE_ACCESS_ALLOWED_CALLBACK: u8 = 0x09;
pub const ACE_TYPE_ACCESS_DENIED_CALLBACK: u8 = 0x0A;
pub const ACE_TYPE_ACCESS_ALLOWED_CALLBACK_OBJECT: u8 = 0x0B;
pub const ACE_TYPE_ACCESS_DENIED_CALLBACK_OBJECT: u8 = 0x0C;
pub const ACE_TYPE_SYSTEM_AUDIT_CALLBACK: u8 = 0x0D;
pub const ACE_TYPE_SYSTEM_AUDIT_CALLBACK_OBJECT: u8 = 0x0F;
pub const ACE_TYPE_SYSTEM_MANDATORY_LABEL: u8 = 0x11;
pub const ACE_TYPE_SYSTEM_RESOURCE_ATTRIBUTE: u8 = 0x12;
pub const ACE_TYPE_SYSTEM_SCOPED_POLICY_ID: u8 = 0x13;

const ACE_OBJECT_TYPE_PRESENT: u32 = 0x01;
const ACE_INHERITED_OBJECT_TYPE_PRESENT: u32 = 0x02;

fn is_object_ace(ace_type: u8) -> bool {
    matches!(
        ace_type,
        ACE_TYPE_ACCESS_ALLOWED_OBJECT
            | ACE_TYPE_ACCESS_DENIED_OBJECT
            | ACE_TYPE_SYSTEM_AUDIT_OBJECT
            | ACE_TYPE_ACCESS_ALLOWED_CALLBACK_OBJECT
            | ACE_TYPE_ACCESS_DENIED_CALLBACK_OBJECT
            | ACE_TYPE_SYSTEM_AUDIT_CALLBACK_OBJECT
    )
}

/// A parsed Access Control Entry.
#[derive(Debug, Clone)]
pub struct Ace {
    pub ace_type: u8,
    pub ace_flags: u8,
    pub mask: u32,
    pub object_type: Option<uuid::Uuid>,
    pub inherited_object_type: Option<uuid::Uuid>,
    pub sid: Sid,
    // Opaque trailing bytes for callback ACEs and types we don't fully parse
    pub trailing: Vec<u8>,
}

impl Ace {
    pub fn from_bytes(data: &[u8]) -> Result<(Self, usize)> {
        if data.len() < 8 {
            return Err(RustyAdError::Parse("ACE too short".into()));
        }
        let ace_type = data[0];
        let ace_flags = data[1];
        let ace_size = read_u16_le(data, 2) as usize;
        if data.len() < ace_size {
            return Err(RustyAdError::Parse(format!(
                "ACE size {} but only {} bytes available",
                ace_size,
                data.len()
            )));
        }

        let body = &data[4..ace_size];
        if body.len() < 4 {
            return Err(RustyAdError::Parse("ACE body too short for mask".into()));
        }
        let mask = read_u32_le(body, 0);
        let mut pos = 4;

        let mut object_type = None;
        let mut inherited_object_type = None;

        if is_object_ace(ace_type) {
            if body.len() < pos + 4 {
                return Err(RustyAdError::Parse("Object ACE too short for Flags".into()));
            }
            let obj_flags = read_u32_le(body, pos);
            pos += 4;
            if obj_flags & ACE_OBJECT_TYPE_PRESENT != 0 {
                if body.len() < pos + 16 {
                    return Err(RustyAdError::Parse("Object ACE truncated at ObjectType".into()));
                }
                object_type = Some(uuid_from_bytes_le(&body[pos..pos + 16]));
                pos += 16;
            }
            if obj_flags & ACE_INHERITED_OBJECT_TYPE_PRESENT != 0 {
                if body.len() < pos + 16 {
                    return Err(RustyAdError::Parse(
                        "Object ACE truncated at InheritedObjectType".into(),
                    ));
                }
                inherited_object_type = Some(uuid_from_bytes_le(&body[pos..pos + 16]));
                pos += 16;
            }
        }

        // Parse the SID — it starts at pos and we know its length from SubAuthorityCount
        if body.len() < pos + 8 {
            return Err(RustyAdError::Parse("ACE too short for SID".into()));
        }
        let sid = Sid::from_bytes(&body[pos..])?;
        let trailing_start = pos + sid.byte_len();
        let trailing = if trailing_start < body.len() {
            body[trailing_start..].to_vec()
        } else {
            Vec::new()
        };

        Ok((
            Self {
                ace_type,
                ace_flags,
                mask,
                object_type,
                inherited_object_type,
                sid,
                trailing,
            },
            ace_size,
        ))
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut ace_data = Vec::new();
        ace_data.extend_from_slice(&self.mask.to_le_bytes());

        if is_object_ace(self.ace_type) {
            let mut flags: u32 = 0;
            if self.object_type.is_some() {
                flags |= ACE_OBJECT_TYPE_PRESENT;
            }
            if self.inherited_object_type.is_some() {
                flags |= ACE_INHERITED_OBJECT_TYPE_PRESENT;
            }
            ace_data.extend_from_slice(&flags.to_le_bytes());
            if let Some(ref ot) = self.object_type {
                ace_data.extend_from_slice(&uuid_to_bytes_le(ot));
            }
            if let Some(ref iot) = self.inherited_object_type {
                ace_data.extend_from_slice(&uuid_to_bytes_le(iot));
            }
        }

        ace_data.extend_from_slice(&self.sid.to_bytes());
        ace_data.extend_from_slice(&self.trailing);

        let ace_size = (4 + ace_data.len()) as u16;
        // Pad to 4-byte alignment
        let padded_size = (ace_size + 3) & !3;

        let mut buf = Vec::with_capacity(padded_size as usize);
        buf.push(self.ace_type);
        buf.push(self.ace_flags);
        buf.extend_from_slice(&padded_size.to_le_bytes());
        buf.extend_from_slice(&ace_data);
        while buf.len() < padded_size as usize {
            buf.push(0);
        }
        buf
    }
}

// ── ACL ──────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct Acl {
    pub revision: u8,
    pub aces: Vec<Ace>,
}

impl Acl {
    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        if data.len() < 8 {
            return Err(RustyAdError::Parse("ACL too short".into()));
        }
        let revision = data[0];
        let ace_count = read_u16_le(data, 4) as usize;
        let mut aces = Vec::with_capacity(ace_count);
        let mut pos = 8; // Skip 8-byte ACL header

        for _ in 0..ace_count {
            if pos >= data.len() {
                break;
            }
            let (ace, consumed) = Ace::from_bytes(&data[pos..])?;
            aces.push(ace);
            pos += consumed;
        }

        Ok(Self { revision, aces })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut ace_bytes = Vec::new();
        for ace in &self.aces {
            ace_bytes.extend_from_slice(&ace.to_bytes());
        }
        let size = (8 + ace_bytes.len()) as u16;

        let mut buf = Vec::with_capacity(size as usize);
        buf.push(self.revision);
        buf.push(0); // Sbz1
        buf.extend_from_slice(&size.to_le_bytes());
        buf.extend_from_slice(&(self.aces.len() as u16).to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes()); // Sbz2
        buf.extend_from_slice(&ace_bytes);
        buf
    }
}

// ── Security Descriptor ──────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct SecurityDescriptor {
    pub revision: u8,
    pub control: u16,
    pub owner_sid: Option<Sid>,
    pub group_sid: Option<Sid>,
    pub dacl: Option<Acl>,
    pub sacl: Option<Acl>,
}

impl SecurityDescriptor {
    pub fn new_empty() -> Self {
        Self {
            revision: 1,
            control: 0x8004, // SE_DACL_PRESENT | SE_SELF_RELATIVE
            owner_sid: Some(Sid::from_string("S-1-5-32-544").unwrap()),
            group_sid: None,
            dacl: Some(Acl {
                revision: 4,
                aces: Vec::new(),
            }),
            sacl: None,
        }
    }

    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        if data.len() < 20 {
            return Err(RustyAdError::Parse("Security descriptor too short".into()));
        }
        let revision = data[0];
        let control = read_u16_le(data, 2);
        let offset_owner = read_u32_le(data, 4) as usize;
        let offset_group = read_u32_le(data, 8) as usize;
        let offset_sacl = read_u32_le(data, 12) as usize;
        let offset_dacl = read_u32_le(data, 16) as usize;

        let owner_sid = if offset_owner != 0 && offset_owner < data.len() {
            Some(Sid::from_bytes(&data[offset_owner..])?)
        } else {
            None
        };

        let group_sid = if offset_group != 0 && offset_group < data.len() {
            Some(Sid::from_bytes(&data[offset_group..])?)
        } else {
            None
        };

        let sacl = if offset_sacl != 0 && offset_sacl < data.len() {
            Some(Acl::from_bytes(&data[offset_sacl..])?)
        } else {
            None
        };

        let dacl = if offset_dacl != 0 && offset_dacl < data.len() {
            Some(Acl::from_bytes(&data[offset_dacl..])?)
        } else {
            None
        };

        Ok(Self {
            revision,
            control,
            owner_sid,
            group_sid,
            dacl,
            sacl,
        })
    }

    /// Serialize to self-relative binary format.
    /// Layout matches bloodyAD/impacket: header, Sacl, Dacl, OwnerSid, GroupSid.
    pub fn to_bytes(&self) -> Vec<u8> {
        let sacl_bytes = self.sacl.as_ref().map(|a| a.to_bytes()).unwrap_or_default();
        let dacl_bytes = self.dacl.as_ref().map(|a| a.to_bytes()).unwrap_or_default();
        let owner_bytes = self.owner_sid.as_ref().map(|s| s.to_bytes()).unwrap_or_default();
        let group_bytes = self.group_sid.as_ref().map(|s| s.to_bytes()).unwrap_or_default();

        let header_len = 20u32;
        let mut offset = header_len;

        let sacl_offset = if !sacl_bytes.is_empty() {
            let o = offset;
            offset += sacl_bytes.len() as u32;
            o
        } else {
            0
        };
        let dacl_offset = if !dacl_bytes.is_empty() {
            let o = offset;
            offset += dacl_bytes.len() as u32;
            o
        } else {
            0
        };
        let owner_offset = if !owner_bytes.is_empty() {
            let o = offset;
            offset += owner_bytes.len() as u32;
            o
        } else {
            0
        };
        let group_offset = if !group_bytes.is_empty() {
            let o = offset;
            offset += group_bytes.len() as u32;
            o
        } else {
            0
        };

        let mut buf = Vec::with_capacity(offset as usize);
        buf.push(self.revision);
        buf.push(0); // Sbz1
        buf.extend_from_slice(&self.control.to_le_bytes());
        buf.extend_from_slice(&owner_offset.to_le_bytes());
        buf.extend_from_slice(&group_offset.to_le_bytes());
        buf.extend_from_slice(&sacl_offset.to_le_bytes());
        buf.extend_from_slice(&dacl_offset.to_le_bytes());
        buf.extend_from_slice(&sacl_bytes);
        buf.extend_from_slice(&dacl_bytes);
        buf.extend_from_slice(&owner_bytes);
        buf.extend_from_slice(&group_bytes);
        buf
    }
}
