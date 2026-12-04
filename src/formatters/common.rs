use std::collections::HashMap;
use std::sync::LazyLock;

// ── Trust constants ──────────────────────────────────────────────────

pub static TRUST_DIRECTION: LazyLock<HashMap<&'static str, u32>> = LazyLock::new(|| {
    HashMap::from([
        ("DISABLED", 0),
        ("INBOUND", 1),
        ("OUTBOUND", 2),
        ("BIDIRECTIONAL", 3),
    ])
});

pub static TRUST_TYPE: LazyLock<HashMap<&'static str, u32>> = LazyLock::new(|| {
    HashMap::from([
        ("DOWNLEVEL", 1),
        ("UPLEVEL", 2),
        ("MIT", 3),
        ("DCE", 4),
    ])
});

pub static TRUST_ATTRIBUTES: LazyLock<HashMap<&'static str, u32>> = LazyLock::new(|| {
    HashMap::from([
        ("NON_TRANSITIVE", 0x1),
        ("UPLEVEL_ONLY", 0x2),
        ("QUARANTINED_DOMAIN", 0x4),
        ("FOREST_TRANSITIVE", 0x8),
        ("CROSS_ORGANIZATION", 0x10),
        ("WITHIN_FOREST", 0x20),
        ("TREAT_AS_EXTERNAL", 0x40),
        ("USES_RC4_ENCRYPTION", 0x80),
        ("CROSS_ORGANIZATION_NO_TGT_DELEGATION", 0x200),
        ("PIM_TRUST", 0x400),
    ])
});

// ── Functional levels ────────────────────────────────────────────────

pub static FUNCTIONAL_LEVEL: LazyLock<HashMap<&'static str, &'static str>> = LazyLock::new(|| {
    HashMap::from([
        ("0", "Windows 2000"),
        ("1", "Windows 2003 Mixed"),
        ("2", "Windows 2003"),
        ("3", "Windows 2008"),
        ("4", "Windows 2008 R2"),
        ("5", "Windows 2012"),
        ("6", "Windows 2012 R2"),
        ("7", "Windows 2016"),
        ("8", "Windows 2019"),
        ("9", "Windows 2022"),
        ("10", "Windows 2025"),
    ])
});

pub static SCHEMA_VERSION: LazyLock<HashMap<&'static str, &'static str>> = LazyLock::new(|| {
    HashMap::from([
        ("13", "Windows 2000 Server"),
        ("30", "Windows 2003"),
        ("31", "Windows 2003 R2"),
        ("44", "Windows 2008"),
        ("47", "Windows 2008 R2"),
        ("56", "Windows 2012"),
        ("69", "Windows 2012 R2"),
        ("87", "Windows 2016"),
        ("88", "Windows 2019/2022"),
        ("90", "Windows 2025 Preview"),
        ("91", "Windows 2025"),
    ])
});

// ── Well-known GUIDs ─────────────────────────────────────────────────

pub static WELLKNOWN_GUID: LazyLock<HashMap<&'static str, &'static str>> = LazyLock::new(|| {
    HashMap::from([
        ("AA312825768811D1ADED00C04FD8D5CD", "GUID_COMPUTERS_CONTAINER_W"),
        ("A9D1CA15768811D1ADED00C04FD8D5CD", "GUID_USERS_CONTAINER_W"),
        ("AB1D30F3768811D1ADED00C04FD8D5CD", "GUID_SYSTEMS_CONTAINER_W"),
        ("A361B2FFFFD211D1AA4B00C04FD7D83A", "GUID_DOMAIN_CONTROLLERS_CONTAINER_W"),
        ("AB8153B7768811D1ADED00C04FD8D5CD", "GUID_DELETED_OBJECTS_CONTAINER_W"),
        ("F4BE92A4C777485E878E9421D53087DB", "GUID_MANAGED_SERVICE_ACCOUNTS_CONTAINER_W"),
        ("1EB93889E40C45DF9F0C64D23BBB6237", "GUID_NTDS_QUOTAS_CONTAINER_W"),
        ("6227F0AF1FC2410D8E3BB10615BB5B0F", "GUID_PROGRAM_DATA_CONTAINER_W"),
        ("09460C08AE1E4A4EA0F64AEE7DAA1E5A", "GUID_FOREIGNSECURITYPRINCIPALS_CONTAINER_W"),
        ("2FBAC1870ADE11D297C400C04FD8D5CD", "GUID_INFRASTRUCTURE_CONTAINER_W"),
        ("AB8153B7768811D1ADED00C04FD8D5CD", "GUID_LOSTANDFOUND_CONTAINER_W"),
    ])
});

// ── LDAP filter escaping (RFC 4515) ──────────────────────────────────

pub fn escape_filter_chars(value: &str) -> String {
    value
        .replace('\\', r"\5c")
        .replace('*', r"\2a")
        .replace('(', r"\28")
        .replace(')', r"\29")
        .replace('\0', r"\00")
        .replace('!', r"\21")
}
