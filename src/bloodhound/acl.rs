use crate::bloodhound::types::{BhAce, wellknown_sid_name};
use crate::formatters::ldap_types::SecurityDescriptor;
use std::collections::HashMap;
use tracing::debug;

// Access mask bits (MS-DTYP 2.4.3 / MS-ADTS 5.1.3.2)
const GENERIC_ALL: u32          = 0x000F01FF;
const GENERIC_WRITE: u32        = 0x00020028;
const WRITE_DACL: u32           = 0x00040000;
const WRITE_OWNER: u32          = 0x00080000;
const DS_WRITE_PROP: u32        = 0x00000020;
const DS_CONTROL_ACCESS: u32    = 0x00000100;
const DS_SELF: u32              = 0x00000008;
const DS_READ_PROP: u32         = 0x00000010;

// ACE flags
const INHERITED_ACE: u8    = 0x10;
const INHERIT_ONLY_ACE: u8 = 0x08;

// Object ACE flags (inside the ACE body, not the header)
const ACE_OBJECT_TYPE_PRESENT: u32           = 0x0001;
const ACE_INHERITED_OBJECT_TYPE_PRESENT: u32 = 0x0002;

// ACE types we care about
const ACCESS_ALLOWED_ACE: u8        = 0x00;
const ACCESS_ALLOWED_OBJECT_ACE: u8 = 0x05;

// Well-known extended rights / property set GUIDs
const GET_CHANGES: &str                   = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2";
const GET_CHANGES_ALL: &str               = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2";
const GET_CHANGES_IN_FILTERED_SET: &str   = "89e95b76-444d-4c62-991a-0facbeda640c";
const WRITE_MEMBER: &str                  = "bf9679c0-0de6-11d0-a285-00aa003049e2";
const USER_FORCE_CHANGE_PASSWORD: &str    = "00299570-246d-11d0-a768-00aa006e0529";
const ALLOWED_TO_ACT: &str                = "3f78c3e5-f79a-46bd-a0b8-9d18116ddc79";
const USER_ACCOUNT_RESTRICTIONS: &str     = "4c164200-20c0-11d0-a768-00aa006e0529";
const WRITE_GPLINK: &str                  = "f30e3bbe-9ff0-11d1-b603-0000f80367c1";
const KEY_CREDENTIAL_LINK: &str           = "5b47d60f-6090-40b2-9f37-2a4de88f3063";
const SPN_GUID: &str                      = "f3a64788-5306-11d1-a9c5-0000f80367c1";
const ENROLL: &str                        = "0e10c968-78fb-11d2-90d4-00c04f79dc55";
const AUTO_ENROLL: &str                   = "a05b8cc2-17bc-4802-a710-e7c15ab866a2";
const LAPS_PASSWORD: &str                 = "a156e052-fb12-45bc-9a00-056271040d9f";
const LAPS_LEGACY: &str                   = "a740f691-b206-4baa-9ab1-559f8985523f";
const LAPS_ENCRYPTED: &str                = "e8309d93-9af6-4e7b-9d2f-5f71de571626";

const IGNORE_SIDS: &[&str] = &["S-1-3-0", "S-1-5-18", "S-1-5-10"];

// Object class GUIDs for ace_applies
fn class_guid(entry_type: &str) -> Option<&'static str> {
    Some(match entry_type.to_lowercase().as_str() {
        "user"      => "bf967aba-0de6-11d0-a285-00aa003049e2",
        "computer"  => "bf967a86-0de6-11d0-a285-00aa003049e2",
        "group"     => "bf967a9c-0de6-11d0-a285-00aa003049e2",
        "domain"    => "19195a5b-6da0-11d0-afd3-00c04fd930c9",
        "gpo"       => "f30e3bc2-9ff0-11d1-b603-0000f80367c1",
        "ou"        => "bf967aa5-0de6-11d0-a285-00aa003049e2",
        "container" => "bf967a8b-0de6-11d0-a285-00aa003049e2",
        "certtemplate" => "e5209ca2-3bba-11d2-90cc-00c04fd91ab1",
        "enterpriseca" => "ee4aa692-3bba-11d2-90cc-00c04fd91ab1",
        _ => return None,
    })
}

fn has_mask(mask: u32, right: u32) -> bool {
    (mask & right) == right
}

fn ace_applies(ace_guid: &str, entry_type: &str) -> bool {
    if let Some(class) = class_guid(entry_type) {
        ace_guid.eq_ignore_ascii_case(class)
    } else {
        false
    }
}

pub struct AclContext {
    pub domain_sid: String,
    pub sid_type_cache: HashMap<String, String>,
}

impl AclContext {
    pub fn resolve_sid_type(&self, sid: &str) -> String {
        if let Some(t) = self.sid_type_cache.get(sid) {
            return t.clone();
        }
        if let Some((_, t)) = wellknown_sid_name(sid) {
            return t.to_string();
        }
        "Base".into()
    }
}

pub fn parse_sd_to_aces(
    sd_bytes: &[u8],
    entry_type: &str,
    has_laps: bool,
    ctx: &AclContext,
) -> (Vec<BhAce>, bool) {
    let sd = match SecurityDescriptor::from_bytes(sd_bytes) {
        Ok(sd) => sd,
        Err(e) => {
            debug!("Failed to parse SD: {}", e);
            return (Vec::new(), false);
        }
    };

    let acl_protected = sd.control & 0x1000 != 0; // SE_DACL_PROTECTED
    let mut aces = Vec::new();

    // Owner → Owns
    if let Some(ref owner) = sd.owner_sid {
        let owner_str = owner.to_string();
        if !IGNORE_SIDS.iter().any(|s| owner_str == *s) {
            aces.push(BhAce {
                principal_sid: owner_str.clone(),
                principal_type: ctx.resolve_sid_type(&owner_str),
                right_name: "Owns".into(),
                is_inherited: false,
            });
        }
    }

    // DACL ACEs
    if let Some(ref dacl) = sd.dacl {
        for ace in &dacl.aces {
            if ace.ace_type != ACCESS_ALLOWED_ACE && ace.ace_type != ACCESS_ALLOWED_OBJECT_ACE {
                continue;
            }

            let sid_str = ace.sid.to_string();
            if IGNORE_SIDS.iter().any(|s| sid_str == *s) {
                continue;
            }

            let is_inherited = ace.ace_flags & INHERITED_ACE != 0;
            let principal_type = ctx.resolve_sid_type(&sid_str);

            if ace.ace_type == ACCESS_ALLOWED_OBJECT_ACE {
                process_object_ace(
                    ace, &sid_str, &principal_type, is_inherited, entry_type,
                    has_laps, &mut aces,
                );
            } else {
                process_simple_ace(
                    ace, &sid_str, &principal_type, is_inherited, entry_type,
                    has_laps, &mut aces,
                );
            }
        }
    }

    (aces, acl_protected)
}

fn process_object_ace(
    ace: &crate::formatters::ldap_types::Ace,
    sid: &str,
    principal_type: &str,
    is_inherited: bool,
    entry_type: &str,
    has_laps: bool,
    aces: &mut Vec<BhAce>,
) {
    let mask = ace.mask;

    // Determine object ACE flags from the body
    // Our Ace struct already has object_type and inherited_object_type as Option<Uuid>
    let has_object_type = ace.object_type.is_some();
    let has_inherited_object_type = ace.inherited_object_type.is_some();

    // Skip: not inherited but has INHERIT_ONLY flag → only applies to children
    if (ace.ace_flags & INHERITED_ACE == 0) && (ace.ace_flags & INHERIT_ONLY_ACE != 0) {
        return;
    }

    // If inherited and has inherited_object_type, check if the ACE applies to this type
    if is_inherited && has_inherited_object_type {
        if let Some(ref iot) = ace.inherited_object_type {
            let iot_str = guid_to_string(iot);
            if !ace_applies(&iot_str, entry_type) {
                return;
            }
        }
    }

    let ace_guid = ace.object_type.as_ref()
        .map(|g| guid_to_string(g))
        .unwrap_or_default();

    let push = |aces: &mut Vec<BhAce>, right: &str| {
        aces.push(BhAce {
            principal_sid: sid.into(),
            principal_type: principal_type.into(),
            right_name: right.into(),
            is_inherited,
        });
    };

    // GenericAll / WriteDacl / WriteOwner / GenericWrite
    if has_mask(mask, GENERIC_ALL) || has_mask(mask, WRITE_DACL)
        || has_mask(mask, WRITE_OWNER) || has_mask(mask, GENERIC_WRITE)
    {
        if has_object_type && !ace_applies(&ace_guid, entry_type) {
            // Object type doesn't apply to this entry — skip broad rights
        } else {
            if has_mask(mask, GENERIC_ALL) {
                if entry_type == "Computer" && has_object_type && has_laps && is_laps_guid(&ace_guid) {
                    push(aces, "ReadLAPSPassword");
                } else {
                    push(aces, "GenericAll");
                }
                return;
            }
            if has_mask(mask, GENERIC_WRITE) {
                push(aces, "GenericWrite");
                if entry_type != "Domain" && entry_type != "Computer" {
                    return;
                }
            }
            if has_mask(mask, WRITE_DACL) {
                push(aces, "WriteDacl");
            }
            if has_mask(mask, WRITE_OWNER) {
                push(aces, "WriteOwner");
            }
        }
    }

    // Property write privileges
    if has_mask(mask, DS_WRITE_PROP) {
        if matches!(entry_type, "User" | "Group" | "Computer" | "GPO" | "OU") && !has_object_type {
            push(aces, "GenericWrite");
        }
        if entry_type == "Group" && can_write_property(ace, WRITE_MEMBER) {
            push(aces, "AddMember");
        }
        if entry_type == "Group" && can_write_property(ace, USER_ACCOUNT_RESTRICTIONS)
            && sid.ends_with("-512")
        {
            push(aces, "WriteAccountRestrictions");
        }
        if entry_type == "Computer" && can_write_property(ace, ALLOWED_TO_ACT) {
            push(aces, "AddAllowedToAct");
        }
        if entry_type == "Computer" && can_write_property(ace, USER_ACCOUNT_RESTRICTIONS)
            && !sid.ends_with("-512")
        {
            push(aces, "WriteAccountRestrictions");
        }
        if entry_type == "OU" && can_write_property(ace, WRITE_GPLINK) {
            push(aces, "WriteGPLink");
        }
        if matches!(entry_type, "User" | "Computer")
            && has_object_type
            && ace_guid.eq_ignore_ascii_case(KEY_CREDENTIAL_LINK)
        {
            push(aces, "AddKeyCredentialLink");
        }
        if matches!(entry_type, "User" | "Computer")
            && has_object_type
            && ace_guid.eq_ignore_ascii_case(SPN_GUID)
        {
            push(aces, "WriteSPN");
        }
    }

    // DS_SELF (validated write)
    if has_mask(mask, DS_SELF) && !has_mask(mask, DS_WRITE_PROP) {
        if entry_type == "Group" && ace_guid.eq_ignore_ascii_case(WRITE_MEMBER) {
            push(aces, "AddSelf");
        }
    }

    // Read property + control access → LAPS
    if has_mask(mask, DS_READ_PROP) && has_mask(mask, DS_CONTROL_ACCESS) {
        if entry_type == "Computer" && has_object_type && has_laps && is_laps_guid(&ace_guid) {
            push(aces, "ReadLAPSPassword");
        }
    }

    // Extended rights
    if has_mask(mask, DS_CONTROL_ACCESS) {
        if matches!(entry_type, "User" | "Domain" | "Computer") && !has_object_type {
            push(aces, "AllExtendedRights");
        }
        if entry_type == "Domain" && has_extended_right(ace, GET_CHANGES) {
            push(aces, "GetChanges");
        }
        if entry_type == "Domain" && has_extended_right(ace, GET_CHANGES_ALL) {
            push(aces, "GetChangesAll");
        }
        if entry_type == "Domain" && has_extended_right(ace, GET_CHANGES_IN_FILTERED_SET) {
            push(aces, "GetChangesInFilteredSet");
        }
        if matches!(entry_type, "User" | "Computer")
            && has_extended_right(ace, USER_FORCE_CHANGE_PASSWORD)
        {
            push(aces, "ForceChangePassword");
        }
        // ADCS: Enroll / AutoEnroll
        if entry_type == "CertTemplate" || entry_type == "EnterpriseCA" {
            if has_extended_right(ace, ENROLL) {
                push(aces, "Enroll");
            }
            if has_extended_right(ace, AUTO_ENROLL) {
                push(aces, "AutoEnroll");
            }
        }
    }
}

fn process_simple_ace(
    ace: &crate::formatters::ldap_types::Ace,
    sid: &str,
    principal_type: &str,
    is_inherited: bool,
    entry_type: &str,
    has_laps: bool,
    aces: &mut Vec<BhAce>,
) {
    let mask = ace.mask;

    let push = |aces: &mut Vec<BhAce>, right: &str| {
        aces.push(BhAce {
            principal_sid: sid.into(),
            principal_type: principal_type.into(),
            right_name: right.into(),
            is_inherited,
        });
    };

    if has_mask(mask, GENERIC_ALL) {
        push(aces, "GenericAll");
        return;
    }
    if has_mask(mask, GENERIC_WRITE) {
        push(aces, "GenericWrite");
    }
    if has_mask(mask, WRITE_DACL) {
        push(aces, "WriteDacl");
    }
    if has_mask(mask, WRITE_OWNER) {
        push(aces, "WriteOwner");
    }

    // For simple ACE on Computer: AllExtendedRights (not for Administrators/DA)
    if entry_type == "Computer"
        && has_mask(mask, DS_CONTROL_ACCESS)
        && !sid.ends_with("S-1-5-32-544")
        && !sid.ends_with("-512")
    {
        push(aces, "AllExtendedRights");
    }

    if has_mask(mask, DS_SELF)
        && sid != "S-1-5-32-544"
        && !sid.ends_with("-512")
        && !sid.ends_with("-519")
    {
        if entry_type == "Group" {
            push(aces, "AddSelf");
        }
    }

    // LAPS check for simple ACEs with GenericAll already handled above
    let _ = has_laps;
}

fn can_write_property(ace: &crate::formatters::ldap_types::Ace, property_guid: &str) -> bool {
    if !has_mask(ace.mask, DS_WRITE_PROP) {
        return false;
    }
    match &ace.object_type {
        None => true, // No ObjectType means write all properties
        Some(guid) => guid_to_string(guid).eq_ignore_ascii_case(property_guid),
    }
}

fn has_extended_right(ace: &crate::formatters::ldap_types::Ace, right_guid: &str) -> bool {
    if !has_mask(ace.mask, DS_CONTROL_ACCESS) {
        return false;
    }
    match &ace.object_type {
        None => true,
        Some(guid) => guid_to_string(guid).eq_ignore_ascii_case(right_guid),
    }
}

fn guid_to_string(uuid: &uuid::Uuid) -> String {
    uuid.to_string().to_lowercase()
}

fn is_laps_guid(guid: &str) -> bool {
    guid.eq_ignore_ascii_case(LAPS_PASSWORD)
        || guid.eq_ignore_ascii_case(LAPS_LEGACY)
        || guid.eq_ignore_ascii_case(LAPS_ENCRYPTED)
}
