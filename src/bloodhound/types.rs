use serde::{Deserialize, Serialize};

pub const BH_VERSION: i32 = 6;
pub const BH_METHODS: i32 = 0;

// ── Top-level JSON wrapper ────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BhCollection {
    pub data: Vec<BhObject>,
    pub meta: BhMeta,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BhMeta {
    pub methods: i32,
    #[serde(rename = "type")]
    pub collection_type: String,
    pub count: i32,
    pub version: i32,
}

impl BhMeta {
    pub fn new(collection_type: &str, count: i32) -> Self {
        Self {
            methods: BH_METHODS,
            collection_type: collection_type.into(),
            count,
            version: BH_VERSION,
        }
    }
}

// ── Generic BH object (all types share these outer fields) ────────

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BhObject {
    #[serde(rename = "ObjectIdentifier")]
    pub object_identifier: String,
    #[serde(rename = "IsDeleted")]
    pub is_deleted: bool,
    #[serde(rename = "IsACLProtected")]
    pub is_acl_protected: bool,
    #[serde(rename = "Properties")]
    pub properties: BhProperties,
    #[serde(rename = "Aces")]
    pub aces: Vec<BhAce>,
    #[serde(rename = "ContainedBy")]
    pub contained_by: Option<BhMember>,

    // User/Computer specific
    #[serde(rename = "PrimaryGroupSID", skip_serializing_if = "Option::is_none")]
    pub primary_group_sid: Option<String>,
    #[serde(rename = "AllowedToDelegate", skip_serializing_if = "Option::is_none")]
    pub allowed_to_delegate: Option<Vec<BhMember>>,
    #[serde(rename = "AllowedToAct", skip_serializing_if = "Option::is_none")]
    pub allowed_to_act: Option<Vec<BhMember>>,
    #[serde(rename = "HasSIDHistory", skip_serializing_if = "Option::is_none")]
    pub has_sid_history: Option<Vec<BhMember>>,
    #[serde(rename = "SPNTargets", skip_serializing_if = "Option::is_none")]
    pub spn_targets: Option<Vec<BhSpnTarget>>,
    #[serde(rename = "DomainSID", skip_serializing_if = "Option::is_none")]
    pub domain_sid: Option<String>,
    #[serde(rename = "UnconstrainedDelegation", skip_serializing_if = "Option::is_none")]
    pub unconstrained_delegation: Option<bool>,

    // Group specific
    #[serde(rename = "Members", skip_serializing_if = "Option::is_none")]
    pub members: Option<Vec<BhMember>>,

    // OU/Container specific
    #[serde(rename = "ChildObjects", skip_serializing_if = "Option::is_none")]
    pub child_objects: Option<Vec<BhMember>>,
    #[serde(rename = "Links", skip_serializing_if = "Option::is_none")]
    pub links: Option<Vec<BhGpLink>>,

    // GPO specific
    #[serde(rename = "GPOChanges", skip_serializing_if = "Option::is_none")]
    pub gpo_changes: Option<serde_json::Value>,

    // Domain specific
    #[serde(rename = "Trusts", skip_serializing_if = "Option::is_none")]
    pub trusts: Option<Vec<BhTrust>>,

    // EnterpriseCA specific
    #[serde(rename = "EnabledCertTemplates", skip_serializing_if = "Option::is_none")]
    pub enabled_cert_templates: Option<Vec<BhMember>>,
}

// ── Properties bag (union of all type-specific properties) ────────

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BhProperties {
    // Common
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub distinguishedname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domainsid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub whencreated: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub highvalue: Option<bool>,

    // User
    #[serde(skip_serializing_if = "Option::is_none")]
    pub samaccountname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub displayname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub admincount: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lastlogon: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lastlogontimestamp: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pwdlastset: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub serviceprincipalnames: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hasspn: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unconstraineddelegation: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub passwordnotreqd: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dontreqpreauth: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sensitive: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trustedtoauth: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sidhistory: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub userpassword: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unixpassword: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unicodepassword: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub homedirectory: Option<String>,
    #[serde(rename = "logonscript", skip_serializing_if = "Option::is_none")]
    pub logon_script: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profilepath: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowedtodelegate: Option<Vec<String>>,
    #[serde(rename = "isGMSA", skip_serializing_if = "Option::is_none")]
    pub gmsa: Option<bool>,
    #[serde(rename = "isMSA", skip_serializing_if = "Option::is_none")]
    pub msa: Option<bool>,

    // Computer
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operatingsystem: Option<String>,
    #[serde(rename = "haslaps", skip_serializing_if = "Option::is_none")]
    pub has_laps: Option<bool>,

    // Group
    #[serde(rename = "isHighValue", skip_serializing_if = "Option::is_none")]
    pub is_high_value: Option<bool>,

    // Domain
    #[serde(skip_serializing_if = "Option::is_none")]
    pub functionallevel: Option<String>,

    // GPO
    #[serde(rename = "gpcpath", skip_serializing_if = "Option::is_none")]
    pub gpc_path: Option<String>,

    // OU
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blocksinheritance: Option<bool>,

    // ADCS CertTemplate
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificatenameflag: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enrollmentflag: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enrolleesuppliessubject: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subjectaltrequireupn: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subjectaltrequiredns: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subjectaltrequiredomaindns: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subjectaltrequireemail: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subjectaltrequirespn: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subjectrequireemail: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requiresmanagerapproval: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nosecurityextension: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schemaversion: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub validityperiod: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub renewalperiod: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ekus: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificateapplicationpolicy: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificatepolicy: Option<Vec<String>>,
    #[serde(rename = "issuancepolicies", skip_serializing_if = "Option::is_none")]
    pub cert_issuancepolicies: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effectiveekus: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authenticationenabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authorizedsignatures: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub applicationpolicies: Option<Vec<String>>,

    // ADCS EnterpriseCA
    #[serde(skip_serializing_if = "Option::is_none")]
    pub caname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dnshostname: Option<String>,
    #[serde(rename = "certchain", skip_serializing_if = "Option::is_none")]
    pub cert_chain: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hasbasicconstraints: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub basicconstraintpathlength: Option<i64>,

    // ADCS shared
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certthumbprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certname: Option<String>,
}

// ── Shared sub-types ──────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BhAce {
    #[serde(rename = "PrincipalSID")]
    pub principal_sid: String,
    #[serde(rename = "PrincipalType")]
    pub principal_type: String,
    #[serde(rename = "RightName")]
    pub right_name: String,
    #[serde(rename = "IsInherited")]
    pub is_inherited: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BhMember {
    #[serde(rename = "ObjectIdentifier")]
    pub object_identifier: String,
    #[serde(rename = "ObjectType", skip_serializing_if = "Option::is_none")]
    pub object_type: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BhSpnTarget {
    #[serde(rename = "ComputerSID")]
    pub computer_sid: String,
    #[serde(rename = "Port")]
    pub port: i32,
    #[serde(rename = "Service")]
    pub service: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BhGpLink {
    #[serde(rename = "IsEnforced")]
    pub is_enforced: bool,
    #[serde(rename = "GUID")]
    pub guid: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BhTrust {
    #[serde(rename = "TargetDomainSid")]
    pub target_domain_sid: String,
    #[serde(rename = "TargetDomainName")]
    pub target_domain_name: String,
    #[serde(rename = "IsTransitive")]
    pub is_transitive: bool,
    #[serde(rename = "SidFilteringEnabled")]
    pub sid_filtering_enabled: bool,
    #[serde(rename = "TrustDirection")]
    pub trust_direction: i32,
    #[serde(rename = "TrustType")]
    pub trust_type: i32,
}

// ── Object type classification ────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AdObjectType {
    User,
    Computer,
    Group,
    Ou,
    Gpo,
    Domain,
    Container,
    Trust,
    // Future RustHound-CE expansions
    ForeignSecurityPrincipal,
    CertTemplate,
    EnterpriseCA,
    RootCA,
    AIACA,
    NtAuthStore,
    IssuancePolicy,
    Schema,
    Site,
    SiteServer,
    SiteSubnet,
    Unknown,
}

impl AdObjectType {
    pub fn collection_name(&self) -> &'static str {
        match self {
            Self::User => "users",
            Self::Computer => "computers",
            Self::Group => "groups",
            Self::Ou => "ous",
            Self::Gpo => "gpos",
            Self::Domain => "domains",
            Self::Container => "containers",
            Self::Trust => "domains",
            Self::ForeignSecurityPrincipal => "containers",
            Self::CertTemplate => "certtemplates",
            Self::EnterpriseCA => "enterprisecas",
            Self::RootCA => "rootcas",
            Self::AIACA => "aiacas",
            Self::NtAuthStore => "ntauthstores",
            Self::IssuancePolicy => "issuancepolicies",
            Self::Schema => "skip",
            Self::Site => "sites",
            Self::SiteServer => "siteservers",
            Self::SiteSubnet => "sitesubnets",
            Self::Unknown => "skip",
        }
    }

    pub fn bh_label(&self) -> &'static str {
        match self {
            Self::User => "User",
            Self::Computer => "Computer",
            Self::Group => "Group",
            Self::Ou => "OU",
            Self::Gpo => "GPO",
            Self::Domain => "Domain",
            Self::Container => "Container",
            Self::Trust => "Domain",
            Self::ForeignSecurityPrincipal => "Group",
            Self::Site => "Site",
            Self::SiteServer => "SiteServer",
            Self::SiteSubnet => "SiteSubnet",
            Self::CertTemplate => "CertTemplate",
            Self::EnterpriseCA => "EnterpriseCA",
            Self::RootCA => "RootCA",
            Self::AIACA => "AIACA",
            Self::NtAuthStore => "NtAuthStore",
            Self::IssuancePolicy => "IssuancePolicy",
            _ => "Base",
        }
    }

    pub fn classify(
        sam_account_type: Option<i64>,
        object_class: &[String],
        dn: &str,
        flags: Option<i64>,
    ) -> Self {
        let has_class = |c: &str| object_class.iter().any(|v| v.eq_ignore_ascii_case(c));
        let dn_upper = dn.to_uppercase();

        // Managed service accounts → User (before computer check, matches RustHound)
        if has_class("msDS-GroupManagedServiceAccount")
            || has_class("msDS-ManagedServiceAccount")
        {
            return Self::User;
        }

        if let Some(sat) = sam_account_type {
            match sat {
                268435456 | 268435457 | 536870912 | 536870913 => return Self::Group,
                805306368 => {
                    if has_class("computer") {
                        return Self::Computer;
                    }
                    return Self::User;
                }
                805306369 => return Self::Computer,
                805306370 => return Self::Trust,
                _ => {}
            }
        }

        // objectClass-based classification (order matches RustHound)
        if has_class("person") && has_class("user") && !has_class("computer") && !has_class("group") {
            return Self::User;
        }
        if has_class("group") {
            return Self::Group;
        }
        if has_class("computer") {
            return Self::Computer;
        }
        if has_class("organizationalUnit") {
            return Self::Ou;
        }
        if has_class("domain") || has_class("domainDNS") {
            // DomainDnsZones and ForestDnsZones have domainDNS class but are not real domains
            if dn_upper.starts_with("DC=DOMAINDNSZONES,")
                || dn_upper.starts_with("DC=FORESTDNSZONES,")
            {
                return Self::Unknown;
            }
            return Self::Domain;
        }
        if has_class("groupPolicyContainer") {
            return Self::Gpo;
        }
        if has_class("foreignSecurityPrincipal") {
            return Self::ForeignSecurityPrincipal;
        }
        if has_class("trustedDomain") {
            return Self::Trust;
        }

        // Schema objects → skip (attributeSchema, classSchema)
        if has_class("attributeSchema") || has_class("classSchema") {
            return Self::Schema;
        }

        // ADCS types (check DN path like RustHound)
        if has_class("certificationAuthority") {
            if dn_upper.contains("CN=CERTIFICATION AUTHORITIES,CN=PUBLIC KEY SERVICES,") {
                return Self::RootCA;
            }
            if dn_upper.contains("CN=AIA,CN=PUBLIC KEY SERVICES,") {
                return Self::AIACA;
            }
            if dn_upper.contains("CN=NTAUTHCERTIFICATES,") {
                return Self::NtAuthStore;
            }
            return Self::RootCA;
        }
        if has_class("pKIEnrollmentService")
            && dn_upper.contains("CN=ENROLLMENT SERVICES,CN=PUBLIC KEY SERVICES,")
        {
            return Self::EnterpriseCA;
        }
        if has_class("pKICertificateTemplate")
            && dn_upper.contains("CN=CERTIFICATE TEMPLATES,CN=PUBLIC KEY SERVICES,")
        {
            return Self::CertTemplate;
        }
        if has_class("msPKI-Enterprise-Oid")
            && dn_upper.contains("CN=OID,CN=PUBLIC KEY SERVICES,")
        {
            // flags=2 means issuance policy, flags=1 means application OID
            if flags == Some(2) {
                return Self::IssuancePolicy;
            }
            return Self::Unknown;
        }

        // Sites (from Configuration NC)
        if has_class("site") {
            return Self::Site;
        }
        if has_class("server") && dn_upper.contains("CN=SITES,") {
            return Self::SiteServer;
        }
        if has_class("subnet") {
            return Self::SiteSubnet;
        }

        // Container types: objects whose objectClass includes "container" or known subclasses
        // Filter out infrastructure objects that BH doesn't care about
        if has_class("container") || has_class("builtinDomain")
            || has_class("sitesContainer") || has_class("configuration")
        {
            // Reject classes that are container subclasses but not BH-relevant
            let dominated = !object_class.iter().any(|c| {
                let cl = c.to_lowercase();
                matches!(
                    cl.as_str(),
                    "ntfrssettings" | "ntfrsreplicaset"
                        | "ipsecbase" | "ipsecfilter" | "ipsecpolicy"
                        | "ipsecnegotiationpolicy" | "ipsecisakmppolicy" | "ipsecnfa"
                        | "filelinktracking" | "linktrackvolentry"
                        | "connectionpoint" | "serviceconnectionpoint"
                        | "serviceadministrationpoint"
                        | "dfsnamespace" | "ntdsservice" | "ntdsdsa"
                        | "losttopentry" | "classstore"
                        | "intellimirrorgroup" | "intellimirrorscp"
                )
            });
            if !dominated {
                return Self::Unknown;
            }
            // Skip CN=Builtin (builtinDomain — groups inside are already collected as groups)
            if has_class("builtinDomain") {
                return Self::Unknown;
            }
            // Skip GUID-named children of CN=Operations under ForestUpdates or DomainUpdates
            if dn_upper.contains(",CN=OPERATIONS,CN=FORESTUPDATES,CN=CONFIGURATION,")
                || dn_upper.contains(",CN=OPERATIONS,CN=DOMAINUPDATES,CN=SYSTEM,")
            {
                let cn_end = dn_upper.find(',').unwrap_or(0);
                let cn = &dn_upper[3..cn_end]; // strip "CN="
                if cn.len() == 36 && cn.chars().filter(|c| *c == '-').count() == 4 {
                    return Self::Unknown;
                }
            }
            // Skip CN=DomainUpdates and CN=Operations,CN=DomainUpdates under CN=System
            if dn_upper.contains("CN=DOMAINUPDATES,CN=SYSTEM,") {
                return Self::Unknown;
            }
            // Skip GPO sub-containers (CN=Machine/CN=User under CN={GUID},CN=Policies,CN=System)
            if dn_upper.contains(",CN=POLICIES,CN=SYSTEM,") {
                // Count commas between start and CN=POLICIES — if > 1, it's a GPO child container
                if let Some(pol_pos) = dn_upper.find(",CN=POLICIES,CN=SYSTEM,") {
                    let prefix = &dn_upper[..pol_pos];
                    if prefix.matches(',').count() >= 1 {
                        return Self::Unknown;
                    }
                }
            }
            return Self::Container;
        }

        Self::Unknown
    }
}

// ── Well-known SIDs ───────────────────────────────────────────────

pub fn wellknown_sid_name(sid: &str) -> Option<(&'static str, &'static str)> {
    Some(match sid {
        "S-1-0-0" => ("Null Authority", "User"),
        "S-1-1-0" => ("Everyone", "Group"),
        "S-1-2-0" => ("Local", "Group"),
        "S-1-2-1" => ("Console Logon", "Group"),
        "S-1-3-0" => ("Creator Owner", "User"),
        "S-1-3-1" => ("Creator Group", "Group"),
        "S-1-3-4" => ("Owner Rights", "Group"),
        "S-1-5-1" => ("Dialup", "Group"),
        "S-1-5-2" => ("Network", "Group"),
        "S-1-5-3" => ("Batch", "Group"),
        "S-1-5-4" => ("Interactive", "Group"),
        "S-1-5-6" => ("Service", "Group"),
        "S-1-5-7" => ("Anonymous", "Group"),
        "S-1-5-9" => ("Enterprise Domain Controllers", "Group"),
        "S-1-5-10" => ("Principal Self", "User"),
        "S-1-5-11" => ("Authenticated Users", "Group"),
        "S-1-5-13" => ("Terminal Server Users", "Group"),
        "S-1-5-14" => ("Remote Interactive Logon", "Group"),
        "S-1-5-15" => ("This Organization", "Group"),
        "S-1-5-17" => ("IUSR", "User"),
        "S-1-5-18" => ("Local System", "User"),
        "S-1-5-19" => ("Local Service", "User"),
        "S-1-5-20" => ("Network Service", "User"),
        "S-1-5-32-544" => ("Administrators", "Group"),
        "S-1-5-32-545" => ("Users", "Group"),
        "S-1-5-32-546" => ("Guests", "Group"),
        "S-1-5-32-548" => ("Account Operators", "Group"),
        "S-1-5-32-549" => ("Server Operators", "Group"),
        "S-1-5-32-550" => ("Print Operators", "Group"),
        "S-1-5-32-551" => ("Backup Operators", "Group"),
        "S-1-5-32-552" => ("Replicators", "Group"),
        "S-1-5-32-554" => ("Pre-Windows 2000 Compatible Access", "Group"),
        "S-1-5-32-555" => ("Remote Desktop Users", "Group"),
        "S-1-5-32-556" => ("Network Configuration Operators", "Group"),
        "S-1-5-32-557" => ("Incoming Forest Trust Builders", "Group"),
        "S-1-5-32-558" => ("Performance Monitor Users", "Group"),
        "S-1-5-32-559" => ("Performance Log Users", "Group"),
        "S-1-5-32-560" => ("Windows Authorization Access Group", "Group"),
        "S-1-5-32-561" => ("Terminal Server License Servers", "Group"),
        "S-1-5-32-562" => ("Distributed COM Users", "Group"),
        "S-1-5-32-568" => ("IIS_IUSRS", "Group"),
        "S-1-5-32-569" => ("Cryptographic Operators", "Group"),
        "S-1-5-32-573" => ("Event Log Readers", "Group"),
        "S-1-5-32-574" => ("Certificate Service DCOM Access", "Group"),
        "S-1-5-32-575" => ("RDS Remote Access Servers", "Group"),
        "S-1-5-32-576" => ("RDS Endpoint Servers", "Group"),
        "S-1-5-32-577" => ("RDS Management Servers", "Group"),
        "S-1-5-32-578" => ("Hyper-V Administrators", "Group"),
        "S-1-5-32-579" => ("Access Control Assistance Operators", "Group"),
        "S-1-5-32-580" => ("Remote Management Users", "Group"),
        _ => return None,
    })
}

// Well-known domain-relative RIDs
pub fn wellknown_domain_rid(rid: u32) -> Option<(&'static str, bool)> {
    Some(match rid {
        500 => ("Administrator", true),
        502 => ("KRBTGT", true),
        512 => ("Domain Admins", true),
        513 => ("Domain Users", false),
        514 => ("Domain Guests", false),
        515 => ("Domain Computers", false),
        516 => ("Domain Controllers", true),
        517 => ("Cert Publishers", false),
        518 => ("Schema Admins", true),
        519 => ("Enterprise Admins", true),
        520 => ("Group Policy Creator Owners", false),
        521 => ("Read-only Domain Controllers", false),
        522 => ("Cloneable Domain Controllers", false),
        525 => ("Protected Users", false),
        526 => ("Key Admins", true),
        527 => ("Enterprise Key Admins", true),
        553 => ("RAS and IAS Servers", false),
        571 => ("Allowed RODC Password Replication Group", false),
        572 => ("Denied RODC Password Replication Group", false),
        _ => return None,
    })
}
