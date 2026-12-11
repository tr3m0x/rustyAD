use crate::bloodhound::acl::{AclContext, parse_sd_to_aces};
use crate::bloodhound::types::*;
use crate::formatters::ldap_types::Sid;
use crate::network::{AdLdapClient, LdapControl, LdapScope, RawSearchEntry};
use crate::network::ber;
use anyhow::Result;
use std::collections::HashMap;
use tracing::info;

const PAGE_SIZE: i32 = 999;

fn format_guid_le(raw: &[u8]) -> String {
    if raw.len() != 16 {
        return hex::encode(raw);
    }
    // Microsoft GUID: first 3 groups are little-endian
    format!(
        "{:02X}{:02X}{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        raw[3], raw[2], raw[1], raw[0],
        raw[5], raw[4],
        raw[7], raw[6],
        raw[8], raw[9],
        raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
    )
}

// SD_FLAGS: OWNER (1) + GROUP (2) + DACL (4) = 7, matching bloodyAD
fn pki_cert_name_flags(value: u64) -> String {
    let flags: &[(u64, &str)] = &[
        (0x00000001, "ENROLLEE_SUPPLIES_SUBJECT"),
        (0x00000002, "ADD_EMAIL"),
        (0x00000004, "ADD_OBJ_GUID"),
        (0x00000008, "OLD_CERT_SUPPLIES_SUBJECT_AND_ALT_NAME"),
        (0x00000100, "ADD_DIRECTORY_PATH"),
        (0x00010000, "ENROLLEE_SUPPLIES_SUBJECT_ALT_NAME"),
        (0x00400000, "SUBJECT_ALT_REQUIRE_DOMAIN_DNS"),
        (0x00800000, "SUBJECT_ALT_REQUIRE_SPN"),
        (0x01000000, "SUBJECT_ALT_REQUIRE_DIRECTORY_GUID"),
        (0x02000000, "SUBJECT_ALT_REQUIRE_UPN"),
        (0x04000000, "SUBJECT_ALT_REQUIRE_EMAIL"),
        (0x08000000, "SUBJECT_ALT_REQUIRE_DNS"),
        (0x10000000, "SUBJECT_REQUIRE_DNS_AS_CN"),
        (0x20000000, "SUBJECT_REQUIRE_EMAIL"),
        (0x40000000, "SUBJECT_REQUIRE_COMMON_NAME"),
        (0x80000000, "SUBJECT_REQUIRE_DIRECTORY_PATH"),
    ];
    flags.iter()
        .filter(|(bit, _)| value & bit != 0)
        .map(|(_, name)| *name)
        .collect::<Vec<_>>()
        .join(", ")
}

fn pki_enrollment_flags(value: u64) -> String {
    let flags: &[(u64, &str)] = &[
        (0x00000001, "INCLUDE_SYMMETRIC_ALGORITHMS"),
        (0x00000002, "PEND_ALL_REQUESTS"),
        (0x00000004, "PUBLISH_TO_KRA_CONTAINER"),
        (0x00000008, "PUBLISH_TO_DS"),
        (0x00000010, "AUTO_ENROLLMENT_CHECK_USER_DS_CERTIFICATE"),
        (0x00000020, "AUTO_ENROLLMENT"),
        (0x00000040, "PREVIOUS_APPROVAL_VALIDATE_REENROLLMENT"),
        (0x00000080, "CT_FLAG_DOMAIN_AUTHENTICATION_NOT_REQUIRED"),
        (0x00000100, "USER_INTERACTION_REQUIRED"),
        (0x00000200, "ADD_TEMPLATE_NAME"),
        (0x00000400, "REMOVE_INVALID_CERTIFICATE_FROM_PERSONAL_STORE"),
        (0x00000800, "ALLOW_ENROLL_ON_BEHALF_OF"),
        (0x00001000, "ADD_OCSP_NOCHECK"),
        (0x00002000, "ENABLE_KEY_REUSE_ON_NT_TOKEN_KEYSET_STORAGE_FULL"),
        (0x00004000, "NOREVOCATIONINFOINISSUEDCERTS"),
        (0x00008000, "INCLUDE_BASIC_CONSTRAINTS_FOR_EE_CERTS"),
        (0x00010000, "ALLOW_PREVIOUS_APPROVAL_KEYBASEDRENEWAL_VALIDATE_REENROLLMENT"),
        (0x00020000, "ISSUANCE_POLICIES_FROM_REQUEST"),
        (0x00040000, "SKIP_AUTO_RENEWAL"),
        (0x00080000, "NO_SECURITY_EXTENSION"),
    ];
    flags.iter()
        .filter(|(bit, _)| value & bit != 0)
        .map(|(_, name)| *name)
        .collect::<Vec<_>>()
        .join(", ")
}

fn filetime_span_to_string(raw: &[u8]) -> String {
    if raw.len() < 8 { return String::new(); }
    let ticks = i64::from_le_bytes([raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7]]);
    let abs_ticks = ticks.unsigned_abs();
    let total_seconds = abs_ticks / 10_000_000;
    let hours = total_seconds / 3600;
    let days = total_seconds / 86400;
    let weeks = days / 7;
    let years = days / 365;
    let rem_days = days % 365;
    if years > 0 && rem_days == 0 {
        if years == 1 { "1 year".into() } else { format!("{} years", years) }
    } else if years > 0 {
        if years == 1 { format!("1 year, {} days", rem_days) } else { format!("{} years, {} days", years, rem_days) }
    } else if weeks > 0 && days % 7 == 0 {
        if weeks == 1 { "1 week".into() } else { format!("{} weeks", weeks) }
    } else if days > 0 {
        if days == 1 { "1 day".into() } else { format!("{} days", days) }
    } else if hours > 0 {
        if hours == 1 { "1 hour".into() } else { format!("{} hours", hours) }
    } else {
        "0 hours".into()
    }
}

fn sd_flags_control() -> LdapControl {
    let value = ber::encode_sequence(&[ber::encode_integer(7)]);
    LdapControl::new("1.2.840.113556.1.4.801", true, Some(value))
}

// SHOW_DELETED control
fn show_deleted_control() -> LdapControl {
    LdapControl::new("1.2.840.113556.1.4.417", true, None)
}

pub struct BhCollector<'a> {
    ldap: &'a mut AdLdapClient,
    domain_nc: String,
    domain_fqdn: String,
    domain_sid: String,
    // Caches
    dn_to_sid: HashMap<String, String>,
    dn_to_type: HashMap<String, String>,
    sid_to_type: HashMap<String, String>,
}

impl<'a> BhCollector<'a> {
    pub async fn new(ldap: &'a mut AdLdapClient) -> Result<BhCollector<'a>> {
        let domain_nc = ldap.domain_nc.clone();
        let domain_fqdn = ldap.domain_name.clone();

        // Get the domain SID from the domain object
        let domain_entries: Vec<RawSearchEntry> = ldap
            .search(
                &domain_nc,
                "(objectClass=domain)",
                LdapScope::Base,
                vec!["objectSid"],
            )
            .await?;

        let domain_sid = domain_entries
            .first()
            .and_then(|e| e.bin_attrs.get("objectSid"))
            .and_then(|v| v.first())
            .and_then(|b| Sid::from_bytes(b).ok())
            .map(|s| s.to_string())
            .unwrap_or_default();

        info!("BloodHound collection: domain={}, sid={}", domain_fqdn, domain_sid);

        Ok(BhCollector {
            ldap,
            domain_nc,
            domain_fqdn,
            domain_sid,
            dn_to_sid: HashMap::new(),
            dn_to_type: HashMap::new(),
            sid_to_type: HashMap::new(),
        })
    }

    pub async fn collect(&mut self) -> Result<BhResults> {
        info!("Collecting all AD objects...");

        let attrs = vec![
            "*",
            "nTSecurityDescriptor",
            "msDS-User-Account-Control-Computed",
        ];

        // Collect from all naming contexts (order: Domain, Configuration, DomainDns, ForestDns)
        // Skip Schema NC — all attributeSchema/classSchema objects are classified as Schema→skip
        let mut naming_contexts: Vec<String> = Vec::new();
        naming_contexts.push(self.domain_nc.clone());
        naming_contexts.push(self.ldap.config_nc.clone());
        for nc in &self.ldap.app_ncs {
            naming_contexts.push(nc.clone());
        }

        let mut entries: Vec<RawSearchEntry> = Vec::new();
        for nc in &naming_contexts {
            let controls = vec![sd_flags_control(), show_deleted_control()];
            info!("Collecting from: {}", nc);
            match self.ldap.paged_search(
                nc,
                "(objectClass=*)",
                LdapScope::Subtree,
                attrs.clone(),
                controls,
                PAGE_SIZE,
            ).await {
                Ok(nc_entries) => {
                    info!("  {} entries from {}", nc_entries.len(), nc);
                    entries.extend(nc_entries);
                }
                Err(e) => {
                    info!("  Skipping {} ({})", nc, e);
                }
            }
        }

        info!("Collected {} raw entries total", entries.len());

        // Phase 1: classify and build caches
        let mut classified: Vec<(AdObjectType, RawSearchEntry)> = Vec::new();
        for entry in entries {
            let obj_type = classify_entry(&entry);
            self.cache_entry(&entry, &obj_type);
            classified.push((obj_type, entry));
        }

        info!("Cache: {} DN→SID, {} SID→type", self.dn_to_sid.len(), self.sid_to_type.len());

        // Phase 2: build BH objects
        let acl_ctx = AclContext {
            domain_sid: self.domain_sid.clone(),
            sid_type_cache: self.sid_to_type.clone(),
        };

        let mut results = BhResults::default();

        for (obj_type, entry) in &classified {
            // Skip schema objects and unknowns
            if matches!(obj_type, AdObjectType::Schema | AdObjectType::Unknown) {
                continue;
            }
            let bh_obj = self.build_bh_object(entry, obj_type, &acl_ctx);
            match obj_type {
                AdObjectType::User => results.users.push(bh_obj),
                AdObjectType::Computer => results.computers.push(bh_obj),
                AdObjectType::Group => results.groups.push(bh_obj),
                AdObjectType::Ou => results.ous.push(bh_obj),
                AdObjectType::Gpo => results.gpos.push(bh_obj),
                AdObjectType::Domain => results.domains.push(bh_obj),
                AdObjectType::Container => {
                    results.containers.push(bh_obj);
                }
                AdObjectType::ForeignSecurityPrincipal => {
                    // Skip individual FSPs — only the parent container
                    // (CN=ForeignSecurityPrincipals) matters for BH graph
                }
                AdObjectType::Trust => results.domains.push(bh_obj),
                AdObjectType::Site => results.sites.push(bh_obj),
                AdObjectType::SiteServer => results.siteservers.push(bh_obj),
                AdObjectType::SiteSubnet => results.sitesubnets.push(bh_obj),
                AdObjectType::CertTemplate => results.cert_templates.push(bh_obj),
                AdObjectType::EnterpriseCA => results.enterprise_cas.push(bh_obj),
                AdObjectType::RootCA => results.root_cas.push(bh_obj),
                AdObjectType::AIACA => results.aia_cas.push(bh_obj),
                AdObjectType::NtAuthStore => results.ntauth_stores.push(bh_obj),
                AdObjectType::IssuancePolicy => results.issuance_policies.push(bh_obj),
                _ => {}
            }
        }

        // Phase 2b: add synthetic well-known SID objects for ACE resolution
        self.add_synthetic_principals(&mut results);

        // Phase 3: resolve group members (explicit "member" attribute)
        for (_, entry) in &classified {
            self.resolve_group_members(entry, &mut results);
        }

        // Phase 3b: add users/computers to their primary group
        self.resolve_primary_group_members(&classified, &mut results);

        // Phase 4: resolve container child objects
        for (obj_type, entry) in &classified {
            self.resolve_contained_by(entry, obj_type, &mut results);
        }

        // Phase 5: resolve EnterpriseCA enabled cert templates
        self.resolve_enabled_cert_templates(&classified, &mut results);

        let adcs_total = results.cert_templates.len()
            + results.enterprise_cas.len()
            + results.root_cas.len()
            + results.aia_cas.len()
            + results.ntauth_stores.len()
            + results.issuance_policies.len();
        info!(
            "BH output: {} users, {} computers, {} groups, {} OUs, {} GPOs, {} domains, {} containers, {} sites, {} siteservers",
            results.users.len(),
            results.computers.len(),
            results.groups.len(),
            results.ous.len(),
            results.gpos.len(),
            results.domains.len(),
            results.containers.len(),
            results.sites.len(),
            results.siteservers.len(),
        );
        if adcs_total > 0 {
            info!(
                "ADCS: {} certtemplates, {} enterprisecas, {} rootcas, {} aiacas, {} ntauthstores, {} issuancepolicies",
                results.cert_templates.len(),
                results.enterprise_cas.len(),
                results.root_cas.len(),
                results.aia_cas.len(),
                results.ntauth_stores.len(),
                results.issuance_policies.len(),
            );
        }

        Ok(results)
    }

    fn cache_entry(&mut self, entry: &RawSearchEntry, obj_type: &AdObjectType) {
        let dn = entry.dn.to_uppercase();
        let bh_type = obj_type.bh_label().to_string();

        // SID-bearing objects
        if let Some(sid_bytes) = entry.bin_attrs.get("objectSid").and_then(|v| v.first()) {
            if let Ok(sid) = Sid::from_bytes(sid_bytes) {
                let sid_str = sid.to_string();
                self.dn_to_sid.insert(dn.clone(), sid_str.clone());
                self.sid_to_type.insert(sid_str, bh_type.clone());
            }
        }

        // Non-SID objects use objectGUID (formatted as dashed LE GUID)
        if !self.dn_to_sid.contains_key(&dn) {
            if let Some(guid_bytes) = entry.bin_attrs.get("objectGUID").and_then(|v| v.first()) {
                self.dn_to_sid.insert(dn.clone(), format_guid_le(guid_bytes));
            }
        }

        self.dn_to_type.insert(dn, bh_type);
    }

    fn build_bh_object(
        &self,
        entry: &RawSearchEntry,
        obj_type: &AdObjectType,
        acl_ctx: &AclContext,
    ) -> BhObject {
        let get = |name: &str| -> Option<String> {
            entry.attrs.get(name).and_then(|v| v.first()).cloned()
        };
        let get_all = |name: &str| -> Vec<String> {
            entry.attrs.get(name).cloned().unwrap_or_default()
        };

        let dn = &entry.dn;
        let entry_type_label = obj_type.bh_label();
        let domain_upper = self.domain_fqdn.to_uppercase();

        // Object identifier: SID for security principals, objectGUID (LE dashed) for others
        let object_id = entry
            .bin_attrs
            .get("objectSid")
            .and_then(|v| v.first())
            .and_then(|b| Sid::from_bytes(b).ok())
            .map(|s| s.to_string())
            .or_else(|| {
                entry.bin_attrs.get("objectGUID")
                    .and_then(|v| v.first())
                    .map(|b| format_guid_le(b))
            })
            .unwrap_or_default();

        // Build principal name
        let sam = get("sAMAccountName").unwrap_or_default();
        let name = match obj_type {
            AdObjectType::Computer => {
                let short = sam.trim_end_matches('$');
                format!("{}.{}", short, domain_upper)
            }
            AdObjectType::Gpo => {
                get("displayName")
                    .map(|n| format!("{}@{}", n.to_uppercase(), domain_upper))
                    .unwrap_or_default()
            }
            AdObjectType::Ou | AdObjectType::Container => {
                let cn = get("name").unwrap_or_default();
                format!("{}@{}", cn.to_uppercase(), domain_upper)
            }
            AdObjectType::Domain => domain_upper.clone(),
            AdObjectType::CertTemplate | AdObjectType::EnterpriseCA | AdObjectType::RootCA
            | AdObjectType::AIACA | AdObjectType::NtAuthStore | AdObjectType::IssuancePolicy => {
                let cn = get("name").or_else(|| get("cn")).unwrap_or(sam.clone());
                format!("{}@{}", cn.to_uppercase(), domain_upper)
            }
            _ => format!("{}@{}", sam.to_uppercase(), domain_upper),
        };

        // UAC parsing
        let uac: u32 = get("userAccountControl")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let enabled = uac & 0x0002 == 0; // !ACCOUNTDISABLE
        let unconstrained = uac & 0x80000 != 0; // TRUSTED_FOR_DELEGATION
        let pwd_not_reqd = uac & 0x0020 != 0; // PASSWD_NOTREQD
        let dont_req_preauth = uac & 0x400000 != 0; // DONT_REQ_PREAUTH
        let sensitive = uac & 0x100000 != 0; // NOT_DELEGATED
        let trusted_to_auth = uac & 0x1000000 != 0; // TRUSTED_TO_AUTH_FOR_DELEGATION

        // Admin count
        let admin_count: bool = get("adminCount")
            .and_then(|v| v.parse::<i32>().ok())
            .map(|v| v != 0)
            .unwrap_or(false);

        // Timestamps (Windows FILETIME to epoch seconds)
        let filetime_to_epoch = |name: &str| -> Option<i64> {
            get(name)
                .and_then(|v| v.parse::<i64>().ok())
                .filter(|&v| v > 0 && v < 0x7FFF_FFFF_FFFF_FFFF)
                .map(|v| (v / 10_000_000) - 11_644_473_600)
        };

        // whencreated is LDAP GeneralizedTime "20060102150405.0Z" → epoch
        let when_created = get("whenCreated").and_then(|v| parse_ldap_time(&v));

        // SPN list
        let spns = get_all("servicePrincipalName");
        let has_spn = !spns.is_empty();

        // objectClass
        let obj_classes = get_all("objectClass");
        let is_gmsa = obj_classes.iter().any(|c| c.eq_ignore_ascii_case("msDS-GroupManagedServiceAccount"));
        let is_msa = obj_classes.iter().any(|c| c.eq_ignore_ascii_case("msDS-ManagedServiceAccount"));

        // OS
        let os = get("operatingSystem");

        // LAPS
        let has_laps = entry.attrs.contains_key("ms-Mcs-AdmPwdExpirationTime")
            || entry.attrs.contains_key("msLAPS-PasswordExpirationTime");

        // ACL
        let (aces, acl_protected) = entry
            .bin_attrs
            .get("nTSecurityDescriptor")
            .and_then(|v| v.first())
            .map(|sd| parse_sd_to_aces(sd, entry_type_label, has_laps, acl_ctx))
            .unwrap_or((Vec::new(), false));

        // Primary group SID = domain SID + "-" + primaryGroupID
        let primary_group_sid = get("primaryGroupID")
            .and_then(|v| v.parse::<u32>().ok())
            .map(|rid| format!("{}-{}", self.domain_sid, rid));

        // ContainedBy (parent)
        let contained_by = self.resolve_parent(dn);

        // GPO gPCFileSysPath
        let gpc_path = get("gPCFileSysPath");

        // OU blocksinheritance via gPOptions
        let blocks = get("gPOptions")
            .and_then(|v| v.parse::<i32>().ok())
            .map(|v| v & 1 != 0);

        // High-value detection
        let high_value = is_high_value(&object_id, obj_type, &self.domain_sid);

        // SID history
        let sid_history: Vec<String> = entry
            .bin_attrs
            .get("sIDHistory")
            .map(|vals| {
                vals.iter()
                    .filter_map(|b| Sid::from_bytes(b).ok())
                    .map(|s| s.to_string())
                    .collect()
            })
            .unwrap_or_default();

        // Allowed to delegate
        let allowed_to_delegate: Vec<String> = get_all("msDS-AllowedToDelegateTo");

        // Description
        let description = get("description");

        // Functional level for domain
        let func_level = get("msDS-Behavior-Version").map(|v| {
            match v.as_str() {
                "0" => "2000 Mixed/Native".into(),
                "1" => "2003 Interim".into(),
                "2" => "2003".into(),
                "3" => "2008".into(),
                "4" => "2008 R2".into(),
                "5" => "2012".into(),
                "6" => "2012 R2".into(),
                "7" => "2016".into(),
                "8" => "2019".into(),
                "9" => "2022".into(),
                "10" => "2025".into(),
                _ => format!("Unknown ({})", v),
            }
        });

        // ADCS cert template properties
        let is_cert_template = *obj_type == AdObjectType::CertTemplate;
        let cert_name_flag_raw = get("msPKI-Certificate-Name-Flag")
            .and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
        let cert_enrollment_flag_raw = get("msPKI-Enrollment-Flag")
            .and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
        let cert_name_flag = if is_cert_template { Some(pki_cert_name_flags(cert_name_flag_raw)) } else { None };
        let enrollment_flag = if is_cert_template { Some(pki_enrollment_flags(cert_enrollment_flag_raw)) } else { None };
        let schema_version = if is_cert_template {
            get("msPKI-Template-Schema-Version").and_then(|v| v.parse::<i64>().ok())
        } else { None };
        let ekus: Vec<String> = if is_cert_template { get_all("pKIExtendedKeyUsage") } else { Vec::new() };
        let cert_app_policy: Vec<String> = if is_cert_template { get_all("msPKI-Certificate-Application-Policy") } else { Vec::new() };
        let effective_ekus = if is_cert_template {
            let sv = schema_version.unwrap_or(1);
            if sv == 1 && !ekus.is_empty() {
                ekus.clone()
            } else {
                cert_app_policy.clone()
            }
        } else { Vec::new() };
        let auth_oids = ["1.3.6.1.5.5.7.3.2", "1.3.6.1.5.2.3.4", "1.3.6.1.4.1.311.20.2.2", "2.5.29.37.0"];
        let auth_enabled = if is_cert_template {
            Some(effective_ekus.iter().any(|e| auth_oids.contains(&e.as_str())) || effective_ekus.is_empty())
        } else { None };
        let validity_period = if is_cert_template {
            entry.bin_attrs.get("pKIExpirationPeriod").and_then(|v| v.first()).map(|b| filetime_span_to_string(b))
        } else { None };
        let renewal_period = if is_cert_template {
            entry.bin_attrs.get("pKIOverlapPeriod").and_then(|v| v.first()).map(|b| filetime_span_to_string(b))
        } else { None };

        // Build properties
        let properties = BhProperties {
            domain: Some(domain_upper.clone()),
            name: Some(name),
            distinguishedname: Some(dn.clone()),
            domainsid: Some(self.domain_sid.clone()),
            description,
            whencreated: when_created,
            highvalue: Some(high_value),
            samaccountname: Some(sam),
            displayname: get("displayName"),
            email: get("mail"),
            title: get("title"),
            enabled: Some(enabled),
            admincount: Some(admin_count),
            lastlogon: filetime_to_epoch("lastLogon"),
            lastlogontimestamp: filetime_to_epoch("lastLogonTimestamp"),
            pwdlastset: filetime_to_epoch("pwdLastSet"),
            serviceprincipalnames: if !spns.is_empty() { Some(spns) } else { None },
            hasspn: Some(has_spn),
            unconstraineddelegation: Some(unconstrained),
            passwordnotreqd: Some(pwd_not_reqd),
            dontreqpreauth: Some(dont_req_preauth),
            sensitive: Some(sensitive),
            trustedtoauth: Some(trusted_to_auth),
            sidhistory: if !sid_history.is_empty() { Some(sid_history.clone()) } else { None },
            allowedtodelegate: if !allowed_to_delegate.is_empty() { Some(allowed_to_delegate.clone()) } else { None },
            gmsa: if is_gmsa { Some(true) } else { None },
            msa: if is_msa { Some(true) } else { None },
            operatingsystem: os,
            has_laps: Some(has_laps),
            functionallevel: func_level,
            gpc_path,
            blocksinheritance: blocks,
            // ADCS CertTemplate
            certificatenameflag: cert_name_flag.clone(),
            enrollmentflag: enrollment_flag.clone(),
            enrolleesuppliessubject: if is_cert_template { Some(cert_name_flag.as_deref().unwrap_or("").contains("ENROLLEE_SUPPLIES_SUBJECT")) } else { None },
            subjectaltrequireupn: if is_cert_template { Some(cert_name_flag.as_deref().unwrap_or("").contains("SUBJECT_ALT_REQUIRE_UPN")) } else { None },
            subjectaltrequiredns: if is_cert_template { Some(cert_name_flag.as_deref().unwrap_or("").contains("SUBJECT_ALT_REQUIRE_DNS")) } else { None },
            subjectaltrequiredomaindns: if is_cert_template { Some(cert_name_flag.as_deref().unwrap_or("").contains("SUBJECT_ALT_REQUIRE_DOMAIN_DNS")) } else { None },
            subjectaltrequireemail: if is_cert_template { Some(cert_name_flag.as_deref().unwrap_or("").contains("SUBJECT_ALT_REQUIRE_EMAIL")) } else { None },
            subjectaltrequirespn: if is_cert_template { Some(cert_name_flag.as_deref().unwrap_or("").contains("SUBJECT_ALT_REQUIRE_SPN")) } else { None },
            subjectrequireemail: if is_cert_template { Some(cert_name_flag.as_deref().unwrap_or("").contains("SUBJECT_REQUIRE_EMAIL")) } else { None },
            requiresmanagerapproval: if is_cert_template { Some(enrollment_flag.as_deref().unwrap_or("").contains("PEND_ALL_REQUESTS")) } else { None },
            nosecurityextension: if is_cert_template { Some(enrollment_flag.as_deref().unwrap_or("").contains("NO_SECURITY_EXTENSION")) } else { None },
            schemaversion: schema_version,
            oid: if is_cert_template { get("msPKI-Cert-Template-OID") } else { None },
            validityperiod: validity_period,
            renewalperiod: renewal_period,
            ekus: if is_cert_template && !ekus.is_empty() { Some(ekus) } else { None },
            certificateapplicationpolicy: if is_cert_template && !cert_app_policy.is_empty() { Some(cert_app_policy) } else { None },
            certificatepolicy: if is_cert_template { let v = get_all("msPKI-Certificate-Policy"); if !v.is_empty() { Some(v) } else { None } } else { None },
            cert_issuancepolicies: if is_cert_template { let v = get_all("msPKI-RA-Policies"); if !v.is_empty() { Some(v) } else { None } } else { None },
            effectiveekus: if is_cert_template && !effective_ekus.is_empty() { Some(effective_ekus) } else { None },
            authenticationenabled: auth_enabled,
            authorizedsignatures: if is_cert_template { get("msPKI-RA-Signature").and_then(|v| v.parse::<i64>().ok()) } else { None },
            applicationpolicies: if is_cert_template { let v = get_all("msPKI-RA-Application-Policies"); if !v.is_empty() { Some(v) } else { None } } else { None },
            // ADCS CA properties
            caname: if matches!(obj_type, AdObjectType::EnterpriseCA | AdObjectType::RootCA) { get("cn") } else { None },
            dnshostname: if *obj_type == AdObjectType::EnterpriseCA { get("dNSHostName") } else { None },
            cert_chain: None,
            hasbasicconstraints: None,
            basicconstraintpathlength: None,
            certthumbprint: None,
            certname: None,
            ..Default::default()
        };

        BhObject {
            object_identifier: object_id.clone(),
            is_deleted: get("isDeleted").map(|v| v.eq_ignore_ascii_case("true")).unwrap_or(false),
            is_acl_protected: acl_protected,
            properties,
            aces,
            contained_by,
            primary_group_sid,
            has_sid_history: if !sid_history.is_empty() {
                Some(sid_history.iter().map(|s| BhMember {
                    object_identifier: s.clone(),
                    object_type: Some("Base".into()),
                }).collect())
            } else { None },
            allowed_to_delegate: if !allowed_to_delegate.is_empty() {
                Some(allowed_to_delegate.iter().map(|spn| BhMember {
                    object_identifier: spn.clone(),
                    object_type: Some("Computer".into()),
                }).collect())
            } else { None },
            domain_sid: Some(self.domain_sid.clone()),
            unconstrained_delegation: Some(unconstrained),
            members: if *obj_type == AdObjectType::Group { Some(Vec::new()) } else { None },
            child_objects: if matches!(obj_type, AdObjectType::Ou | AdObjectType::Container | AdObjectType::Domain) {
                Some(Vec::new())
            } else { None },
            links: if matches!(obj_type, AdObjectType::Ou | AdObjectType::Domain) {
                Some(self.parse_gplink(get_first_attr(entry, "gPLink")))
            } else { None },
            trusts: if *obj_type == AdObjectType::Domain { Some(Vec::new()) } else { None },
            ..Default::default()
        }
    }

    fn add_synthetic_principals(&self, results: &mut BhResults) {
        let domain_upper = self.domain_fqdn.to_uppercase();
        let ds = &self.domain_sid;
        let domain_users_sid = format!("{}-513", ds);
        let domain_computers_sid = format!("{}-515", ds);

        // Collect DC computer SIDs for Enterprise Domain Controllers
        let dc_sids: Vec<String> = results.computers.iter()
            .filter(|c| {
                c.properties.unconstraineddelegation.unwrap_or(false)
                    && c.properties.operatingsystem.as_deref()
                        .map(|os| os.to_lowercase().contains("server"))
                        .unwrap_or(false)
            })
            .map(|c| c.object_identifier.clone())
            .collect();

        // Implicit membership groups: Everyone and Authenticated Users
        // contain Domain Users (-513) and Domain Computers (-515)
        let implicit_members = vec![
            BhMember { object_identifier: domain_users_sid.clone(), object_type: Some("Group".into()) },
            BhMember { object_identifier: domain_computers_sid.clone(), object_type: Some("Group".into()) },
        ];

        // Enterprise Domain Controllers: actual DC objects
        let edc_members: Vec<BhMember> = dc_sids.iter().map(|s| BhMember {
            object_identifier: s.clone(),
            object_type: Some("Computer".into()),
        }).collect();

        // (SID, name, highvalue, members)
        let synthetics: Vec<(&str, &str, bool, Vec<BhMember>)> = vec![
            ("S-1-1-0", "EVERYONE", false, implicit_members.clone()),
            ("S-1-5-4", "INTERACTIVE", false, Vec::new()),
            ("S-1-5-9", "ENTERPRISE DOMAIN CONTROLLERS", false, edc_members),
            ("S-1-5-11", "AUTHENTICATED USERS", false, implicit_members),
            ("S-1-5-15", "THIS ORGANIZATION", false, Vec::new()),
            ("S-1-5-32-544", "ADMINISTRATORS", true, Vec::new()),
            ("S-1-5-32-548", "ACCOUNT OPERATORS", true, Vec::new()),
            ("S-1-5-32-550", "PRINT OPERATORS", true, Vec::new()),
            ("S-1-5-32-554", "PRE-WINDOWS 2000 COMPATIBLE ACCESS", false, Vec::new()),
            ("S-1-5-32-557", "INCOMING FOREST TRUST BUILDERS", false, Vec::new()),
            ("S-1-5-32-560", "WINDOWS AUTHORIZATION ACCESS GROUP", false, Vec::new()),
            ("S-1-5-32-561", "TERMINAL SERVER LICENSE SERVERS", false, Vec::new()),
        ];

        for (sid, name, hv, members) in synthetics {
            if results.groups.iter().any(|g| g.object_identifier == sid) {
                // Already exists from LDAP — just add membership if missing
                if let Some(g) = results.groups.iter_mut().find(|g| g.object_identifier == sid) {
                    if !members.is_empty() {
                        if let Some(ref mut existing) = g.members {
                            for m in &members {
                                if !existing.iter().any(|e| e.object_identifier == m.object_identifier) {
                                    existing.push(m.clone());
                                }
                            }
                        }
                    }
                }
                continue;
            }
            results.groups.push(BhObject {
                object_identifier: sid.to_string(),
                properties: BhProperties {
                    domain: Some(domain_upper.clone()),
                    name: Some(format!("{}@{}", name, domain_upper)),
                    domainsid: Some(self.domain_sid.clone()),
                    highvalue: Some(hv),
                    ..Default::default()
                },
                members: Some(members),
                ..Default::default()
            });
        }

        // NT AUTHORITY as a synthetic user
        let nt_sid = "S-1-5-20";
        if !results.users.iter().any(|u| u.object_identifier == nt_sid) {
            results.users.push(BhObject {
                object_identifier: nt_sid.to_string(),
                properties: BhProperties {
                    domain: Some(domain_upper.clone()),
                    name: Some(format!("NT AUTHORITY@{}", domain_upper)),
                    domainsid: Some(self.domain_sid.clone()),
                    highvalue: Some(false),
                    ..Default::default()
                },
                ..Default::default()
            });
        }
    }

    fn resolve_group_members(&self, entry: &RawSearchEntry, results: &mut BhResults) {
        let obj_classes = entry.attrs.get("objectClass").cloned().unwrap_or_default();
        if !obj_classes.iter().any(|c| c.eq_ignore_ascii_case("group")) {
            return;
        }

        let members_dns = entry.attrs.get("member").cloned().unwrap_or_default();
        if members_dns.is_empty() {
            return;
        }

        let group_sid = entry
            .bin_attrs
            .get("objectSid")
            .and_then(|v| v.first())
            .and_then(|b| Sid::from_bytes(b).ok())
            .map(|s| s.to_string())
            .unwrap_or_default();

        if let Some(group) = results.groups.iter_mut().find(|g| g.object_identifier == group_sid) {
            let mut member_list = Vec::new();
            for member_dn in &members_dns {
                let dn_upper = member_dn.to_uppercase();
                let member_sid = self.dn_to_sid.get(&dn_upper).cloned().unwrap_or(dn_upper.clone());
                let member_type = self.dn_to_type.get(&dn_upper).cloned().unwrap_or("Base".into());
                member_list.push(BhMember {
                    object_identifier: member_sid,
                    object_type: Some(member_type),
                });
            }
            group.members = Some(member_list);
        }
    }

    fn resolve_enabled_cert_templates(&self, classified: &[(AdObjectType, RawSearchEntry)], results: &mut BhResults) {
        // Build name→GUID map from cert templates (bare name, case-insensitive)
        let mut name_to_guid: HashMap<String, String> = HashMap::new();
        for ct in &results.cert_templates {
            let full_name = ct.properties.name.as_deref().unwrap_or("");
            let bare_name = full_name.rsplit_once('@').map_or(full_name, |(n, _)| n);
            name_to_guid.insert(bare_name.to_uppercase(), ct.object_identifier.clone());
        }

        // For each EnterpriseCA entry, read certificateTemplates and resolve to GUIDs
        for (obj_type, entry) in classified {
            if *obj_type != AdObjectType::EnterpriseCA {
                continue;
            }
            let ca_sid = entry.bin_attrs.get("objectGUID")
                .and_then(|v| v.first())
                .map(|b| format_guid_le(b))
                .unwrap_or_default();

            // certificateTemplates can be multi-valued or semicolon-separated
            let raw_vals = entry.attrs.get("certificateTemplates").cloned().unwrap_or_default();
            let mut enabled = Vec::new();
            for val in &raw_vals {
                for tname in val.split(';') {
                    let tname = tname.trim();
                    if tname.is_empty() { continue; }
                    if let Some(guid) = name_to_guid.get(&tname.to_uppercase()) {
                        enabled.push(BhMember {
                            object_identifier: guid.clone(),
                            object_type: Some("CertTemplate".into()),
                        });
                    }
                }
            }

            if let Some(ca) = results.enterprise_cas.iter_mut().find(|c| c.object_identifier == ca_sid) {
                ca.enabled_cert_templates = Some(enabled);
            }
        }
    }

    fn resolve_primary_group_members(&self, classified: &[(AdObjectType, RawSearchEntry)], results: &mut BhResults) {
        // Build a map of group SID -> index in results.groups (owned keys)
        let group_idx: HashMap<String, usize> = results.groups.iter().enumerate()
            .map(|(i, g)| (g.object_identifier.clone(), i))
            .collect();

        for (obj_type, entry) in classified {
            if !matches!(obj_type, AdObjectType::User | AdObjectType::Computer) {
                continue;
            }
            let pg_rid = match entry.attrs.get("primaryGroupID").and_then(|v| v.first()) {
                Some(v) => v.clone(),
                None => continue,
            };
            let pg_sid = format!("{}-{}", self.domain_sid, pg_rid);
            let member_sid = entry.bin_attrs.get("objectSid")
                .and_then(|v| v.first())
                .and_then(|b| Sid::from_bytes(b).ok())
                .map(|s| s.to_string());
            let member_sid = match member_sid {
                Some(s) => s,
                None => continue,
            };
            let member_type = obj_type.bh_label().to_string();

            if let Some(&idx) = group_idx.get(&pg_sid) {
                if let Some(ref mut members) = results.groups[idx].members {
                    if !members.iter().any(|m| m.object_identifier == member_sid) {
                        members.push(BhMember {
                            object_identifier: member_sid,
                            object_type: Some(member_type),
                        });
                    }
                }
            }
        }
    }

    fn resolve_contained_by(&self, entry: &RawSearchEntry, _obj_type: &AdObjectType, results: &mut BhResults) {
        let dn = entry.dn.to_uppercase();
        let parent = self.get_parent_dn(&dn);
        if parent.is_empty() {
            return;
        }

        let parent_sid = self.dn_to_sid.get(&parent).cloned().unwrap_or_default();
        let parent_type = self.dn_to_type.get(&parent).cloned().unwrap_or("Base".into());
        if parent_sid.is_empty() {
            return;
        }

        // Find the parent in results and add this as a child
        let child_sid = self.dn_to_sid.get(&dn).cloned().unwrap_or_default();
        if child_sid.is_empty() {
            return;
        }
        let child_type = self.dn_to_type.get(&dn).cloned().unwrap_or("Base".into());
        let child_member = BhMember {
            object_identifier: child_sid,
            object_type: Some(child_type),
        };

        // Add to parent's child_objects
        for collection in [
            &mut results.domains,
            &mut results.ous,
            &mut results.containers,
        ] {
            if let Some(parent_obj) = collection.iter_mut().find(|o| o.object_identifier == parent_sid) {
                if let Some(ref mut children) = parent_obj.child_objects {
                    children.push(child_member);
                    return;
                }
            }
        }
    }

    fn resolve_parent(&self, dn: &str) -> Option<BhMember> {
        let dn_upper = dn.to_uppercase();
        let parent = self.get_parent_dn(&dn_upper);
        if parent.is_empty() {
            return None;
        }
        let parent_sid = self.dn_to_sid.get(&parent)?;
        let parent_type = self.dn_to_type.get(&parent).cloned().unwrap_or("Base".into());
        Some(BhMember {
            object_identifier: parent_sid.clone(),
            object_type: Some(parent_type),
        })
    }

    fn get_parent_dn(&self, dn: &str) -> String {
        // Skip first component (CN=..., or OU=...,)
        if let Some(idx) = dn.find(',') {
            dn[idx + 1..].to_string()
        } else {
            String::new()
        }
    }

    fn parse_gplink(&self, gplink: Option<&str>) -> Vec<BhGpLink> {
        let gplink = match gplink {
            Some(v) if !v.is_empty() => v,
            _ => return Vec::new(),
        };

        // Format: [LDAP://cn={GUID},cn=policies,...;0][LDAP://...;2]
        let mut links = Vec::new();
        for part in gplink.split(']') {
            let part = part.trim_start_matches('[');
            if part.is_empty() {
                continue;
            }
            let parts: Vec<&str> = part.splitn(2, ';').collect();
            if parts.len() != 2 {
                continue;
            }
            let dn = parts[0]
                .trim_start_matches("LDAP://")
                .trim_start_matches("ldap://")
                .to_uppercase();
            let enforced = parts[1].parse::<i32>().unwrap_or(0) & 2 != 0;

            // Resolve GPO DN to SID (objectGUID)
            let gpo_id = self.dn_to_sid.get(&dn).cloned().unwrap_or(dn);
            links.push(BhGpLink {
                is_enforced: enforced,
                guid: gpo_id,
            });
        }
        links
    }
}

// ── Results container ─────────────────────────────────────────────

#[derive(Default)]
pub struct BhResults {
    pub users: Vec<BhObject>,
    pub computers: Vec<BhObject>,
    pub groups: Vec<BhObject>,
    pub ous: Vec<BhObject>,
    pub gpos: Vec<BhObject>,
    pub domains: Vec<BhObject>,
    pub containers: Vec<BhObject>,
    // Sites
    pub sites: Vec<BhObject>,
    pub siteservers: Vec<BhObject>,
    pub sitesubnets: Vec<BhObject>,
    // ADCS
    pub cert_templates: Vec<BhObject>,
    pub enterprise_cas: Vec<BhObject>,
    pub root_cas: Vec<BhObject>,
    pub aia_cas: Vec<BhObject>,
    pub ntauth_stores: Vec<BhObject>,
    pub issuance_policies: Vec<BhObject>,
}

// ── Helpers ───────────────────────────────────────────────────────

fn classify_entry(entry: &RawSearchEntry) -> AdObjectType {
    let sat = entry
        .attrs
        .get("sAMAccountType")
        .and_then(|v| v.first())
        .and_then(|v| v.parse::<i64>().ok());
    let flags = entry
        .attrs
        .get("flags")
        .and_then(|v| v.first())
        .and_then(|v| v.parse::<i64>().ok());
    let classes = entry.attrs.get("objectClass").cloned().unwrap_or_default();
    AdObjectType::classify(sat, &classes, &entry.dn, flags)
}

fn get_first_attr<'e>(entry: &'e RawSearchEntry, name: &str) -> Option<&'e str> {
    entry.attrs.get(name).and_then(|v| v.first()).map(|s| s.as_str())
}

fn parse_ldap_time(s: &str) -> Option<i64> {
    // "20060102150405.0Z" → epoch
    if s.len() < 14 {
        return None;
    }
    let year: i64 = s[0..4].parse().ok()?;
    let month: i64 = s[4..6].parse().ok()?;
    let day: i64 = s[6..8].parse().ok()?;
    let hour: i64 = s[8..10].parse().ok()?;
    let min: i64 = s[10..12].parse().ok()?;
    let sec: i64 = s[12..14].parse().ok()?;

    // Rough epoch calculation (not accounting for leap seconds etc.)
    fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
        let y = if m <= 2 { y - 1 } else { y };
        let era = y / 400;
        let yoe = y - era * 400;
        let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        era * 146097 + doe - 719468
    }

    let days = days_from_civil(year, month, day);
    Some(days * 86400 + hour * 3600 + min * 60 + sec)
}

fn is_high_value(sid: &str, obj_type: &AdObjectType, domain_sid: &str) -> bool {
    // Well-known high-value groups/accounts
    let high_value_rids = [500, 502, 512, 516, 518, 519, 526, 527];

    if sid.starts_with(domain_sid) {
        if let Some(rid_str) = sid.rsplit('-').next() {
            if let Ok(rid) = rid_str.parse::<u32>() {
                if high_value_rids.contains(&rid) {
                    return true;
                }
            }
        }
    }

    // Built-in high-value groups
    matches!(sid,
        "S-1-5-32-544" | "S-1-5-32-548" | "S-1-5-32-549" |
        "S-1-5-32-550" | "S-1-5-32-551"
    )
}
