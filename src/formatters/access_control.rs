use bitflags::bitflags;

// ── 2.4.7 SECURITY_INFORMATION ───────────────────────────────────────

pub const OWNER_SECURITY_INFORMATION: u32 = 0x00000001;
pub const GROUP_SECURITY_INFORMATION: u32 = 0x00000002;
pub const DACL_SECURITY_INFORMATION: u32 = 0x00000004;
pub const SACL_SECURITY_INFORMATION: u32 = 0x00000008;

// ── ADS_RIGHTS_ENUM ──────────────────────────────────────────────────

bitflags! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct AccessMask: u32 {
        const GENERIC_READ                  = 0x8000_0000;
        const GENERIC_WRITE                 = 0x4000_0000;
        const GENERIC_EXECUTE               = 0x2000_0000;
        const GENERIC_ALL                   = 0x1000_0000;
        const MAXIMUM_ALLOWED               = 0x0200_0000;
        const ACCESS_SYSTEM_SECURITY        = 0x0100_0000;
        const SYNCHRONIZE                   = 0x0010_0000;
        const WRITE_OWNER                   = 0x0008_0000;
        const WRITE_DACL                    = 0x0004_0000;
        const READ_CONTROL                  = 0x0002_0000;
        const DELETE                        = 0x0001_0000;
        const DS_CONTROL_ACCESS             = 0x0000_0100;
        const DS_CREATE_CHILD               = 0x0000_0001;
        const DS_DELETE_CHILD               = 0x0000_0002;
        const DS_READ_PROP                  = 0x0000_0010;
        const DS_WRITE_PROP                 = 0x0000_0020;
        const DS_SELF                       = 0x0000_0008;
        const FULL_CONTROL                  = 0x000F_01FF;
    }
}

// ── ACE_FLAGS ────────────────────────────────────────────────────────

bitflags! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct AceFlags: u8 {
        const CONTAINER_INHERIT     = 0x02;
        const FAILED_ACCESS         = 0x80;
        const INHERIT_ONLY          = 0x08;
        const INHERITED             = 0x10;
        const NO_PROPAGATE_INHERIT  = 0x04;
        const OBJECT_INHERIT        = 0x01;
        const SUCCESSFUL_ACCESS     = 0x40;
    }
}

// ── UserAccountControl flags ─────────────────────────────────────────

bitflags! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct UacFlags: u32 {
        const SCRIPT                            = 0x0001;
        const ACCOUNTDISABLE                    = 0x0002;
        const HOMEDIR_REQUIRED                  = 0x0008;
        const LOCKOUT                           = 0x0010;
        const PASSWD_NOTREQD                    = 0x0020;
        const PASSWD_CANT_CHANGE                = 0x0040;
        const ENCRYPTED_TEXT_PWD_ALLOWED         = 0x0080;
        const TEMP_DUPLICATE_ACCOUNT            = 0x0100;
        const NORMAL_ACCOUNT                    = 0x0200;
        const INTERDOMAIN_TRUST_ACCOUNT         = 0x0800;
        const WORKSTATION_TRUST_ACCOUNT         = 0x1000;
        const SERVER_TRUST_ACCOUNT              = 0x2000;
        const DONT_EXPIRE_PASSWORD              = 0x0001_0000;
        const MNS_LOGON_ACCOUNT                 = 0x0002_0000;
        const SMARTCARD_REQUIRED                = 0x0004_0000;
        const TRUSTED_FOR_DELEGATION            = 0x0008_0000;
        const NOT_DELEGATED                     = 0x0010_0000;
        const USE_DES_KEY_ONLY                  = 0x0020_0000;
        const DONT_REQ_PREAUTH                  = 0x0040_0000;
        const PASSWORD_EXPIRED                  = 0x0080_0000;
        const TRUSTED_TO_AUTH_FOR_DELEGATION     = 0x0100_0000;
        const PARTIAL_SECRETS_ACCOUNT           = 0x0400_0000;
        const USE_AES_KEYS                      = 0x0800_0000;
    }
}

impl UacFlags {
    pub fn flag_names(self) -> Vec<&'static str> {
        let mut names = Vec::new();
        if self.contains(Self::SCRIPT) { names.push("SCRIPT"); }
        if self.contains(Self::ACCOUNTDISABLE) { names.push("ACCOUNTDISABLE"); }
        if self.contains(Self::HOMEDIR_REQUIRED) { names.push("HOMEDIR_REQUIRED"); }
        if self.contains(Self::LOCKOUT) { names.push("LOCKOUT"); }
        if self.contains(Self::PASSWD_NOTREQD) { names.push("PASSWD_NOTREQD"); }
        if self.contains(Self::PASSWD_CANT_CHANGE) { names.push("PASSWD_CANT_CHANGE"); }
        if self.contains(Self::ENCRYPTED_TEXT_PWD_ALLOWED) { names.push("ENCRYPTED_TEXT_PWD_ALLOWED"); }
        if self.contains(Self::TEMP_DUPLICATE_ACCOUNT) { names.push("TEMP_DUPLICATE_ACCOUNT"); }
        if self.contains(Self::NORMAL_ACCOUNT) { names.push("NORMAL_ACCOUNT"); }
        if self.contains(Self::INTERDOMAIN_TRUST_ACCOUNT) { names.push("INTERDOMAIN_TRUST_ACCOUNT"); }
        if self.contains(Self::WORKSTATION_TRUST_ACCOUNT) { names.push("WORKSTATION_TRUST_ACCOUNT"); }
        if self.contains(Self::SERVER_TRUST_ACCOUNT) { names.push("SERVER_TRUST_ACCOUNT"); }
        if self.contains(Self::DONT_EXPIRE_PASSWORD) { names.push("DONT_EXPIRE_PASSWORD"); }
        if self.contains(Self::MNS_LOGON_ACCOUNT) { names.push("MNS_LOGON_ACCOUNT"); }
        if self.contains(Self::SMARTCARD_REQUIRED) { names.push("SMARTCARD_REQUIRED"); }
        if self.contains(Self::TRUSTED_FOR_DELEGATION) { names.push("TRUSTED_FOR_DELEGATION"); }
        if self.contains(Self::NOT_DELEGATED) { names.push("NOT_DELEGATED"); }
        if self.contains(Self::USE_DES_KEY_ONLY) { names.push("USE_DES_KEY_ONLY"); }
        if self.contains(Self::DONT_REQ_PREAUTH) { names.push("DONT_REQ_PREAUTH"); }
        if self.contains(Self::PASSWORD_EXPIRED) { names.push("PASSWORD_EXPIRED"); }
        if self.contains(Self::TRUSTED_TO_AUTH_FOR_DELEGATION) { names.push("TRUSTED_TO_AUTH_FOR_DELEGATION"); }
        if self.contains(Self::PARTIAL_SECRETS_ACCOUNT) { names.push("PARTIAL_SECRETS_ACCOUNT"); }
        if self.contains(Self::USE_AES_KEYS) { names.push("USE_AES_KEYS"); }
        names
    }

    pub fn parse_name(name: &str) -> Option<Self> {
        let name = &name.to_uppercase();
        match name.as_str() {
            "SCRIPT" => Some(Self::SCRIPT),
            "ACCOUNTDISABLE" => Some(Self::ACCOUNTDISABLE),
            "HOMEDIR_REQUIRED" => Some(Self::HOMEDIR_REQUIRED),
            "LOCKOUT" => Some(Self::LOCKOUT),
            "PASSWD_NOTREQD" => Some(Self::PASSWD_NOTREQD),
            "PASSWD_CANT_CHANGE" => Some(Self::PASSWD_CANT_CHANGE),
            "ENCRYPTED_TEXT_PWD_ALLOWED" => Some(Self::ENCRYPTED_TEXT_PWD_ALLOWED),
            "TEMP_DUPLICATE_ACCOUNT" => Some(Self::TEMP_DUPLICATE_ACCOUNT),
            "NORMAL_ACCOUNT" => Some(Self::NORMAL_ACCOUNT),
            "INTERDOMAIN_TRUST_ACCOUNT" => Some(Self::INTERDOMAIN_TRUST_ACCOUNT),
            "WORKSTATION_TRUST_ACCOUNT" => Some(Self::WORKSTATION_TRUST_ACCOUNT),
            "SERVER_TRUST_ACCOUNT" => Some(Self::SERVER_TRUST_ACCOUNT),
            "DONT_EXPIRE_PASSWORD" => Some(Self::DONT_EXPIRE_PASSWORD),
            "MNS_LOGON_ACCOUNT" => Some(Self::MNS_LOGON_ACCOUNT),
            "SMARTCARD_REQUIRED" => Some(Self::SMARTCARD_REQUIRED),
            "TRUSTED_FOR_DELEGATION" => Some(Self::TRUSTED_FOR_DELEGATION),
            "NOT_DELEGATED" => Some(Self::NOT_DELEGATED),
            "USE_DES_KEY_ONLY" => Some(Self::USE_DES_KEY_ONLY),
            "DONT_REQ_PREAUTH" => Some(Self::DONT_REQ_PREAUTH),
            "PASSWORD_EXPIRED" => Some(Self::PASSWORD_EXPIRED),
            "TRUSTED_TO_AUTH_FOR_DELEGATION" => Some(Self::TRUSTED_TO_AUTH_FOR_DELEGATION),
            "PARTIAL_SECRETS_ACCOUNT" => Some(Self::PARTIAL_SECRETS_ACCOUNT),
            "USE_AES_KEYS" => Some(Self::USE_AES_KEYS),
            // Common aliases (bloodyAD compat)
            "DONT_EXPIRE_PASSWD" => Some(Self::DONT_EXPIRE_PASSWORD),
            "PASSWD_CANT_CHANGE_PASSWD" => Some(Self::PASSWD_CANT_CHANGE),
            _ => None,
        }
    }
}
