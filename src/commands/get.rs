use std::collections::HashSet;

use clap::Subcommand;
use serde_json::json;

use crate::connection::ConnectionHandler;
use crate::formatters::access_control::UacFlags;
use crate::formatters::ldap_types::{
    self, SecurityDescriptor, ACE_TYPE_ACCESS_ALLOWED, ACE_TYPE_ACCESS_ALLOWED_OBJECT,
    ACE_TYPE_ACCESS_ALLOWED_CALLBACK, ACE_TYPE_ACCESS_ALLOWED_CALLBACK_OBJECT,
};
use crate::network::ber;
use crate::network::{LdapControl, LdapScope as Scope};

#[derive(Subcommand)]
pub enum GetCommand {
    /// Retrieve LDAP attributes for a target object
    Object {
        /// sAMAccountName, DN or SID of the target ("" for rootDSE)
        target: String,
        /// Attributes to retrieve, comma-separated
        #[arg(long, default_value = "*")]
        attr: String,
        /// Return raw attributes without formatting
        #[arg(long, default_value_t = false)]
        raw: bool,
    },
    /// List children for a given target object
    Children {
        /// sAMAccountName, DN or SID of the target
        #[arg(default_value = "DOMAIN")]
        target: String,
        /// objectClass filter (or "useronly")
        #[arg(long, default_value = "*")]
        otype: String,
        /// Only direct children
        #[arg(long, default_value_t = false)]
        direct: bool,
    },
    /// Search in LDAP database
    Search {
        /// DN of the parent object
        #[arg(long, default_value = "DOMAIN")]
        base: String,
        /// LDAP filter
        #[arg(long, default_value = "(objectClass=*)")]
        filter: String,
        /// Attributes to retrieve, comma-separated
        #[arg(long, default_value = "*")]
        attr: String,
        /// Return raw attributes without formatting
        #[arg(long, default_value_t = false)]
        raw: bool,
    },
    /// Retrieve SID and SAM Account Names of groups a target belongs to
    Membership {
        /// sAMAccountName, DN or SID of the target
        target: String,
        /// Only direct group membership
        #[arg(long, default_value_t = false)]
        no_recurse: bool,
    },
    /// Retrieve DNS records readable by the user
    DnsDump {
        /// Only records in this zone
        #[arg(long)]
        zone: Option<String>,
        /// Exclude system records (_ldap, _kerberos, @, etc.)
        #[arg(long, default_value_t = false)]
        no_detail: bool,
    },
    /// Retrieve objects writable by client
    Writable {
        /// objectClass filter (or "useronly", "ou", "gpo")
        #[arg(long, default_value = "*")]
        otype: String,
        /// Type of right to search
        #[arg(long, default_value = "ALL")]
        right: String,
        /// Show detailed attributes/object types
        #[arg(long, default_value_t = false)]
        detail: bool,
    },
    /// Collect BloodHound-compatible data (users, groups, computers, ACLs, etc.)
    Bloodhound {
        /// Output ZIP file path (default: <timestamp>_rustyad.zip)
        #[arg(short, long)]
        output: Option<String>,
        /// Output as separate JSON files in a directory instead of ZIP
        #[arg(long, default_value_t = false)]
        json_dir: bool,
    },
}

pub async fn run(cmd: &GetCommand, conn: &mut ConnectionHandler) -> anyhow::Result<()> {
    match cmd {
        GetCommand::Object { target, attr, raw } => {
            object(conn, target, attr, *raw, false).await
        }
        GetCommand::Children {
            target,
            otype,
            direct,
        } => children(conn, target, otype, *direct).await,
        GetCommand::Search {
            base,
            filter,
            attr,
            raw,
        } => search(conn, base, filter, attr, *raw, false).await,
        GetCommand::Membership {
            target,
            no_recurse,
        } => membership(conn, target, *no_recurse).await,
        GetCommand::DnsDump { zone, no_detail } => dns_dump(conn, zone.as_deref(), *no_detail).await,
        GetCommand::Writable {
            otype,
            right,
            detail,
        } => writable(conn, otype, right, *detail).await,
        GetCommand::Bloodhound { output, json_dir } => {
            bloodhound_collect(conn, output.as_deref(), *json_dir).await
        }
    }
}

pub async fn run_json(cmd: &GetCommand, conn: &mut ConnectionHandler) -> anyhow::Result<()> {
    match cmd {
        GetCommand::Object { target, attr, raw } => {
            object(conn, target, attr, *raw, true).await
        }
        GetCommand::Search {
            base,
            filter,
            attr,
            raw,
        } => search(conn, base, filter, attr, *raw, true).await,
        _ => run(cmd, conn).await,
    }
}

async fn object(
    conn: &mut ConnectionHandler,
    target: &str,
    attr: &str,
    raw: bool,
    json_out: bool,
) -> anyhow::Result<()> {
    let ldap = conn.ldap().await?;
    let attrs: Vec<&str> = attr.split(',').collect();

    let base = if target.is_empty() {
        "".to_string()
    } else if target == "DOMAIN" {
        ldap.domain_nc.clone()
    } else {
        ldap.dn_resolve(target).await?
    };

    let scope = if target.is_empty() {
        Scope::Base
    } else {
        Scope::Base
    };

    let entries = ldap.search(&base, "(objectClass=*)", scope, attrs).await?;

    if json_out {
        let json_entries: Vec<serde_json::Value> = entries
            .iter()
            .map(|e| json!(e.attrs))
            .collect();
        println!("{}", serde_json::to_string_pretty(&json_entries)?);
    } else {
        for entry in &entries {
            println!();
            println!("distinguishedName: {}", entry.dn);
            let mut sorted_attrs: Vec<_> = entry.attrs.iter().collect();
            sorted_attrs.sort_by_key(|(k, _)| k.to_lowercase());
            for (key, values) in sorted_attrs {
                if key == "distinguishedName" {
                    continue;
                }
                let display_values = format_attribute(key, values, raw);
                println!("{}: {}", key, display_values);
            }
        }
    }
    Ok(())
}

async fn children(
    conn: &mut ConnectionHandler,
    target: &str,
    otype: &str,
    direct: bool,
) -> anyhow::Result<()> {
    let ldap = conn.ldap().await?;
    let base = if target == "DOMAIN" {
        ldap.domain_nc.clone()
    } else {
        ldap.dn_resolve(target).await?
    };

    let scope = if direct { Scope::OneLevel } else { Scope::Subtree };
    let filter = if otype == "useronly" {
        "(sAMAccountType=805306368)".to_string()
    } else {
        format!("(&(objectClass={})(!(distinguishedName={})))", otype, base)
    };

    let entries = ldap
        .search(&base, &filter, scope, vec!["distinguishedName"])
        .await?;

    for entry in &entries {
        println!();
        println!("distinguishedName: {}", entry.dn);
    }
    Ok(())
}

async fn search(
    conn: &mut ConnectionHandler,
    base: &str,
    filter: &str,
    attr: &str,
    raw: bool,
    json_out: bool,
) -> anyhow::Result<()> {
    let ldap = conn.ldap().await?;
    let search_base = if base == "DOMAIN" {
        ldap.domain_nc.clone()
    } else {
        base.to_string()
    };

    let attrs: Vec<&str> = attr.split(',').collect();
    let entries = ldap
        .search(&search_base, filter, Scope::Subtree, attrs)
        .await?;

    if json_out {
        let json_entries: Vec<serde_json::Value> = entries
            .iter()
            .map(|e| json!({"distinguishedName": e.dn, "attributes": e.attrs}))
            .collect();
        println!("{}", serde_json::to_string_pretty(&json_entries)?);
    } else {
        for entry in &entries {
            println!();
            println!("distinguishedName: {}", entry.dn);
            let mut sorted_attrs: Vec<_> = entry.attrs.iter().collect();
            sorted_attrs.sort_by_key(|(k, _)| k.to_lowercase());
            for (key, values) in sorted_attrs {
                if key == "distinguishedName" {
                    continue;
                }
                let display_values = format_attribute(key, values, raw);
                println!("{}: {}", key, display_values);
            }
        }
    }
    Ok(())
}

async fn membership(
    conn: &mut ConnectionHandler,
    target: &str,
    no_recurse: bool,
) -> anyhow::Result<()> {
    let ldap = conn.ldap().await?;

    if no_recurse {
        let target_dn = ldap.dn_resolve(target).await?;
        let entries = ldap
            .search(&target_dn, "(objectClass=*)", Scope::Base, vec!["memberOf"])
            .await?;

        for entry in &entries {
            if let Some(groups) = entry.attrs.get("memberOf") {
                for group in groups {
                    let group_entries = ldap
                        .search(
                            group,
                            "(objectClass=*)",
                            Scope::Base,
                            vec!["objectSid", "sAMAccountName"],
                        )
                        .await?;
                    for ge in &group_entries {
                        println!();
                        println!("distinguishedName: {}", ge.dn);
                        for (k, v) in &ge.attrs {
                            println!("{}: {}", k, v.join("; "));
                        }
                    }
                }
            }
        }
    } else {
        let target_dn = ldap.dn_resolve(target).await?;
        let entries = ldap
            .search(
                &target_dn,
                "(objectClass=*)",
                Scope::Base,
                vec!["tokenGroups"],
            )
            .await?;

        // tokenGroups comes as binary SIDs — collect them first, then resolve
        let mut sid_strings = Vec::new();
        for entry in &entries {
            if let Some(sids) = entry.bin_attrs.get("tokenGroups") {
                for sid_bytes in sids {
                    if let Ok(sid) = crate::formatters::ldap_types::Sid::from_bytes(sid_bytes) {
                        sid_strings.push(sid.to_string());
                    }
                }
            }
        }
        let domain_nc = ldap.domain_nc.clone();
        for sid_str in &sid_strings {
            let filter = format!("(objectSID={})", sid_str);
            let group_entries = ldap
                .search(
                    &domain_nc,
                    &filter,
                    Scope::Subtree,
                    vec!["objectSid", "sAMAccountName"],
                )
                .await?;
            for ge in &group_entries {
                println!();
                println!("distinguishedName: {}", ge.dn);
                for (k, v) in &ge.attrs {
                    println!("{}: {}", k, v.join("; "));
                }
            }
        }
    }
    Ok(())
}

async fn dns_dump(
    conn: &mut ConnectionHandler,
    zone: Option<&str>,
    no_detail: bool,
) -> anyhow::Result<()> {
    let ldap = conn.ldap().await?;
    let filter = "(|(objectClass=dnsNode)(objectClass=dnsZone))";

    let mut search_bases = ldap.app_ncs.clone();
    search_bases.push(ldap.domain_nc.clone());

    for base in &search_bases {
        let entries = ldap
            .search(
                base,
                filter,
                Scope::Subtree,
                vec!["dnsRecord", "name", "objectClass"],
            )
            .await;

        let entries = match entries {
            Ok(e) => e,
            Err(_) => continue,
        };

        for entry in &entries {
            let name = entry
                .attrs
                .get("name")
                .and_then(|v| v.first())
                .map(|s| s.as_str())
                .unwrap_or("?");

            if no_detail {
                let system_names = ["gc", "@", "DomainDnsZones", "ForestDnsZones"];
                if system_names.contains(&name)
                    || name.starts_with("_ldap")
                    || name.starts_with("_kerberos")
                    || name.starts_with("_kpasswd")
                    || name.starts_with("_gc")
                {
                    continue;
                }
            }

            let classes = entry
                .attrs
                .get("objectClass")
                .cloned()
                .unwrap_or_default();

            if classes.iter().any(|c| c == "dnsZone") {
                println!("\nzoneName: {}", name);
                continue;
            }

            // Extract domain suffix from DN
            let dn_parts: Vec<&str> = entry.dn.split(',').collect();
            let domain_suffix = dn_parts
                .get(1)
                .and_then(|p| p.strip_prefix("DC="))
                .unwrap_or("?");

            let display_name = if name == "@" {
                domain_suffix.to_string()
            } else if !name.ends_with('.') {
                format!("{}.{}", name, domain_suffix)
            } else {
                name.to_string()
            };

            println!("\nrecordName: {}", display_name);

            // Parse binary dnsRecord attributes
            if let Some(records) = entry.bin_attrs.get("dnsRecord") {
                for raw in records {
                    if let Ok(rec) = crate::formatters::dns::DnsRecord::parse(raw) {
                        println!("  {}: {}", rec.type_name(), rec.data_string());
                    }
                }
            }
        }
    }
    Ok(())
}

async fn writable(
    conn: &mut ConnectionHandler,
    otype: &str,
    right: &str,
    detail: bool,
) -> anyhow::Result<()> {
    let username = conn.conf.username.clone();
    let ldap = conn.ldap().await?;
    let filter = match otype.to_lowercase().as_str() {
        "useronly" => "(sAMAccountType=805306368)".to_string(),
        "ou" => "(|(objectClass=container)(objectClass=organizationalUnit))".to_string(),
        "gpo" => "(objectClass=groupPolicyContainer)".to_string(),
        _ => format!("(objectClass={})", otype),
    };

    let needs_sd = matches!(right.to_uppercase().as_str(), "DELETE_CHILD" | "ALL");

    // Resolve user SIDs for DELETE_CHILD check
    let user_sids: HashSet<String> = if needs_sd {
        resolve_user_sids(ldap, &username).await.unwrap_or_default()
    } else {
        HashSet::new()
    };

    let mut attrs = vec![
        "distinguishedName",
        "allowedAttributesEffective",
        "sDRightsEffective",
        "allowedChildClassesEffective",
    ];
    if needs_sd {
        attrs.push("nTSecurityDescriptor");
    }

    // SDFlags control: request DACL (4) for DELETE_CHILD detection
    let controls = if needs_sd {
        vec![make_sd_flags_control(4)]
    } else {
        vec![]
    };

    // Search all naming contexts
    let mut search_bases = vec![ldap.domain_nc.clone()];
    search_bases.extend(ldap.app_ncs.clone());

    let mut first = true;
    for search_base in &search_bases {
        let entries = if controls.is_empty() {
            ldap.search(search_base, &filter, Scope::Subtree, attrs.clone())
                .await
        } else {
            ldap.search_with_controls(
                search_base,
                &filter,
                Scope::Subtree,
                attrs.clone(),
                controls.clone(),
            )
            .await
        };

        let entries = match entries {
            Ok(e) => e,
            Err(_) => continue,
        };

        for entry in &entries {
            let write_attrs = entry
                .attrs
                .get("allowedAttributesEffective")
                .cloned()
                .unwrap_or_default();
            let child_classes = entry
                .attrs
                .get("allowedChildClassesEffective")
                .cloned()
                .unwrap_or_default();
            let sd_rights: u32 = entry
                .attrs
                .get("sDRightsEffective")
                .and_then(|v| v.first())
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);

            let has_delete_child = if needs_sd {
                check_delete_child(&entry.bin_attrs, &user_sids)
            } else {
                false
            };

            let has_write = !write_attrs.is_empty();
            let has_child = !child_classes.is_empty();

            let is_writable = match right.to_uppercase().as_str() {
                "WRITE" => has_write || sd_rights > 0,
                "CHILD" => has_child,
                "DELETE_CHILD" => has_delete_child,
                _ => has_write || has_child || sd_rights > 0 || has_delete_child,
            };

            if !is_writable {
                continue;
            }

            // Build output lines
            let mut lines = Vec::new();

            if detail {
                for cls in &child_classes {
                    lines.push(format!("{}: CREATE_CHILD", cls));
                }
                for attr in &write_attrs {
                    let name = if attr == "distinguishedName" {
                        "dn"
                    } else {
                        attr.as_str()
                    };
                    lines.push(format!("{}: WRITE", name));
                }
                if sd_rights & 3 != 0 {
                    lines.push("OWNER: WRITE".to_string());
                }
                if sd_rights & 4 != 0 {
                    lines.push("DACL: WRITE".to_string());
                }
                if sd_rights & 8 != 0 {
                    lines.push("SACL: WRITE".to_string());
                }
                if has_delete_child {
                    lines.push("DELETE_CHILD: DELETE_CHILD".to_string());
                }
            } else {
                let mut perms = Vec::new();
                if has_child {
                    perms.push("CREATE_CHILD");
                }
                if has_write {
                    perms.push("WRITE");
                }
                if has_delete_child {
                    perms.push("DELETE_CHILD");
                }
                if !perms.is_empty() {
                    lines.push(format!("permission: {}", perms.join("; ")));
                }
                if sd_rights & 3 != 0 {
                    lines.push("OWNER: WRITE".to_string());
                }
                if sd_rights & 4 != 0 {
                    lines.push("DACL: WRITE".to_string());
                }
                if sd_rights & 8 != 0 {
                    lines.push("SACL: WRITE".to_string());
                }
            }

            if !first {
                println!();
            }
            first = false;
            print_writable_box(&entry.dn, &lines);
        }
    }
    Ok(())
}

// ── Writable helpers ───────────────────────────────────────────────

fn make_sd_flags_control(flags: u32) -> LdapControl {
    let value = ber::encode_sequence(&[ber::encode_integer(flags as i64)]);
    LdapControl::new("1.2.840.113556.1.4.801", true, Some(value))
}

async fn resolve_user_sids(
    ldap: &mut crate::network::AdLdapClient,
    username: &str,
) -> anyhow::Result<HashSet<String>> {
    let mut sids = HashSet::new();
    if username.is_empty() {
        return Ok(sids);
    }

    let user_dn = ldap.dn_resolve(username).await?;
    let entries = ldap
        .search(
            &user_dn,
            "(objectClass=*)",
            Scope::Base,
            vec!["objectSid", "tokenGroups"],
        )
        .await?;

    for entry in &entries {
        for key in &["objectSid", "tokenGroups"] {
            if let Some(vals) = entry.bin_attrs.get(*key) {
                for sid_bytes in vals {
                    if let Ok(sid) = ldap_types::Sid::from_bytes(sid_bytes) {
                        sids.insert(sid.to_string());
                    }
                }
            }
        }
    }
    Ok(sids)
}

const DELETE_CHILD_MASK: u32 = 0x2;
const ALLOW_TYPES: &[u8] = &[
    ACE_TYPE_ACCESS_ALLOWED,
    ACE_TYPE_ACCESS_ALLOWED_OBJECT,
    ACE_TYPE_ACCESS_ALLOWED_CALLBACK,
    ACE_TYPE_ACCESS_ALLOWED_CALLBACK_OBJECT,
];

fn check_delete_child(
    bin_attrs: &std::collections::HashMap<String, Vec<Vec<u8>>>,
    user_sids: &HashSet<String>,
) -> bool {
    let sd_bytes = match bin_attrs.get("nTSecurityDescriptor") {
        Some(vals) => match vals.first() {
            Some(b) => b,
            None => return false,
        },
        None => return false,
    };

    let sd = match SecurityDescriptor::from_bytes(sd_bytes) {
        Ok(sd) => sd,
        Err(_) => return false,
    };

    let dacl = match &sd.dacl {
        Some(d) => d,
        None => return false,
    };

    for ace in &dacl.aces {
        if !ALLOW_TYPES.contains(&ace.ace_type) {
            continue;
        }
        if !user_sids.contains(&ace.sid.to_string()) {
            continue;
        }
        if ace.mask & DELETE_CHILD_MASK != 0 {
            return true;
        }
    }
    false
}

fn extract_display_name(dn: &str) -> &str {
    let first = match dn.find(',') {
        Some(i) => &dn[..i],
        None => dn,
    };
    match first.find('=') {
        Some(i) => &first[i + 1..],
        None => first,
    }
}

fn print_writable_box(dn: &str, lines: &[String]) {
    let name = extract_display_name(dn);

    // Calculate widths
    let dn_line = dn.len();
    let max_content = lines.iter().map(|l| l.len()).max().unwrap_or(0);
    let name_overhead = 5; // "┌─[ " + " ]"  → 4 + 2 = 6, minus the ┌ counted in border
    let min_for_name = name.len() + 6;
    let inner = max_content.max(dn_line).max(min_for_name);

    let top_dashes = inner.saturating_sub(name.len() + 3);
    let bottom_width = inner + 2;

    // Top border with colored name
    println!(
        "┌─[ \x1b[1;36m{}\x1b[0m ]{:─>w$}┐",
        name,
        "",
        w = top_dashes
    );

    // DN line
    println!("│ {:<w$} │", dn, w = inner);

    // Separator
    if !lines.is_empty() {
        println!("│ {:<w$} │", "", w = inner);
    }

    // Content lines
    for line in lines {
        println!("│ {:<w$} │", line, w = inner);
    }

    // Bottom border
    println!("└{:─>w$}┘", "", w = bottom_width);
}

/// Format attribute values for human display, applying known formatters.
fn format_attribute(key: &str, values: &[String], raw: bool) -> String {
    if raw {
        return values.join("; ");
    }

    match key.to_lowercase().as_str() {
        "useraccountcontrol" | "msds-user-account-control-computed" => {
            if let Some(first) = values.first() {
                if let Ok(val) = first.parse::<u32>() {
                    let flags = UacFlags::from_bits_truncate(val);
                    return flags.flag_names().join(", ");
                }
            }
            values.join("; ")
        }
        _ => values.join("; "),
    }
}

async fn bloodhound_collect(
    conn: &mut ConnectionHandler,
    output: Option<&str>,
    json_dir: bool,
) -> anyhow::Result<()> {
    use crate::bloodhound::collector::BhCollector;
    use crate::bloodhound::output;

    let ldap = conn.ldap().await?;
    let mut collector = BhCollector::new(ldap).await?;
    let results = collector.collect().await?;

    if json_dir {
        let dir = output.unwrap_or("bloodhound_output");
        output::write_json_dir(&results, dir)?;
        println!("BloodHound JSON files written to {}/", dir);
    } else {
        let default_name = format!(
            "{}_rustyad.zip",
            chrono::Local::now().format("%Y%m%d%H%M%S")
        );
        let path = output.unwrap_or(&default_name);
        output::write_zip(&results, path)?;
        println!("BloodHound ZIP written to {}", path);
    }
    Ok(())
}
