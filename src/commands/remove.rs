use clap::Subcommand;


use crate::connection::ConnectionHandler;
use crate::formatters::access_control;
use crate::formatters::ldap_types::Sid;
use crate::utils;

#[derive(Subcommand)]
pub enum RemoveCommand {
    /// Remove an object (user, group, computer, OU, etc.)
    Object {
        /// sAMAccountName, DN or SID of the target
        target: String,
    },
    /// Remove a member from a group
    GroupMember {
        /// sAMAccountName, DN or SID of the group
        group: String,
        /// sAMAccountName, DN or SID of the member
        member: String,
    },
    /// Remove DCSync right for provided trustee
    Dcsync {
        /// sAMAccountName, DN or SID of the trustee
        trustee: String,
    },
    /// Remove full control of trustee on target
    GenericAll {
        /// sAMAccountName, DN or SID of the target
        target: String,
        /// sAMAccountName, DN or SID of the trustee
        trustee: String,
    },
    /// Remove Resource Based Constraint Delegation
    Rbcd {
        /// sAMAccountName, DN or SID of the target
        target: String,
        /// sAMAccountName, DN or SID of the service
        service: String,
    },
    /// Remove Key Credentials from target
    ShadowCredentials {
        /// sAMAccountName, DN or SID of the target
        target: String,
        /// RSA key hash to remove (removes all if omitted)
        #[arg(long)]
        key: Option<String>,
    },
    /// Remove property flags from userAccountControl
    Uac {
        /// sAMAccountName, DN or SID of the target
        target: String,
        /// UAC flag names to remove
        #[arg(short)]
        f: Vec<String>,
    },
    /// Remove a DNS record
    DnsRecord {
        /// Hostname of the record
        name: String,
        /// DNS record data
        data: String,
        /// DNS record type
        #[arg(long, default_value = "A")]
        dnstype: String,
        /// DNS zone
        #[arg(long, default_value = "CurrentDomain")]
        zone: String,
    },
}

pub async fn run(cmd: &RemoveCommand, conn: &mut ConnectionHandler) -> anyhow::Result<()> {
    match cmd {
        RemoveCommand::Object { target } => remove_object(conn, target).await,
        RemoveCommand::GroupMember { group, member } => {
            remove_group_member(conn, group, member).await
        }
        RemoveCommand::Uac { target, f } => remove_uac(conn, target, f).await,
        RemoveCommand::Dcsync { trustee } => remove_dcsync(conn, trustee).await,
        RemoveCommand::GenericAll { target, trustee } => {
            remove_generic_all(conn, target, trustee).await
        }
        RemoveCommand::Rbcd { target, service } => remove_rbcd(conn, target, service).await,
        RemoveCommand::ShadowCredentials { target, key } => {
            remove_shadow_credentials(conn, target, key.as_deref()).await
        }
        RemoveCommand::DnsRecord {
            name,
            data: _,
            dnstype,
            zone: _,
        } => {
            println!("remove dnsRecord: {} {} (not yet fully implemented)", name, dnstype);
            anyhow::bail!("remove dnsRecord — not yet implemented")
        }
    }
}

async fn remove_object(
    conn: &mut ConnectionHandler,
    target: &str,
) -> anyhow::Result<()> {
    let ldap = conn.ldap().await?;
    let dn = ldap.dn_resolve(target).await?;
    ldap.delete_entry(&dn).await?;
    println!("{} has been removed", target);
    Ok(())
}

async fn remove_group_member(
    conn: &mut ConnectionHandler,
    group: &str,
    member: &str,
) -> anyhow::Result<()> {
    let ldap = conn.ldap().await?;

    let member_value = if member.to_lowercase().starts_with("s-1-") {
        format!("<SID={}>", member)
    } else {
        ldap.dn_resolve(member).await?
    };

    let group_dn = ldap.dn_resolve(group).await?;
    ldap.modify_delete(&group_dn, "member", vec![&member_value])
        .await?;

    println!("{} removed from {}", member, group);
    Ok(())
}

async fn remove_uac(
    conn: &mut ConnectionHandler,
    target: &str,
    flags: &[String],
) -> anyhow::Result<()> {
    use crate::formatters::access_control::UacFlags;

    let ldap = conn.ldap().await?;
    let dn = ldap.dn_resolve(target).await?;

    let entries = ldap
        .search(
            &dn,
            "(objectClass=*)",
            crate::network::LdapScope::Base,
            vec!["userAccountControl"],
        )
        .await?;

    let old_uac: u32 = entries
        .first()
        .and_then(|e| e.attrs.get("userAccountControl"))
        .and_then(|v| v.first())
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);

    let mut mask = 0u32;
    for flag_name in flags {
        if let Some(flag) = UacFlags::parse_name(flag_name) {
            mask |= flag.bits();
        } else {
            anyhow::bail!("Unknown UAC flag: {}", flag_name);
        }
    }
    let new_uac = old_uac & !mask;

    ldap.modify_replace(&dn, "userAccountControl", vec![&new_uac.to_string()])
        .await?;

    println!("{:?} property flags removed from {}'s userAccountControl", flags, target);
    Ok(())
}

async fn remove_dcsync(
    conn: &mut ConnectionHandler,
    trustee: &str,
) -> anyhow::Result<()> {
    let ldap = conn.ldap().await?;
    let domain_nc = ldap.domain_nc.clone();

    let trustee_sid_str = ldap.resolve_sid(trustee).await?;
    let trustee_sid = Sid::from_string(&trustee_sid_str)?;

    let mut sd = ldap.get_sd(&domain_nc, "nTSecurityDescriptor", access_control::DACL_SECURITY_INFORMATION).await?;

    let mask = access_control::AccessMask::DS_CONTROL_ACCESS.bits();
    utils::del_right(&mut sd, &trustee_sid, mask, None);

    ldap.set_sd(&domain_nc, "nTSecurityDescriptor", &sd, access_control::DACL_SECURITY_INFORMATION).await?;

    println!("{} can't DCSync anymore", trustee);
    Ok(())
}

async fn remove_generic_all(
    conn: &mut ConnectionHandler,
    target: &str,
    trustee: &str,
) -> anyhow::Result<()> {
    let ldap = conn.ldap().await?;

    let trustee_sid_str = ldap.resolve_sid(trustee).await?;
    let trustee_sid = Sid::from_string(&trustee_sid_str)?;

    let mut sd = ldap.get_sd(target, "nTSecurityDescriptor", access_control::DACL_SECURITY_INFORMATION).await?;

    let mask = access_control::AccessMask::FULL_CONTROL.bits();
    utils::del_right(&mut sd, &trustee_sid, mask, None);

    ldap.set_sd(target, "nTSecurityDescriptor", &sd, access_control::DACL_SECURITY_INFORMATION).await?;

    println!("{} no longer has GenericAll on {}", trustee, target);
    Ok(())
}

async fn remove_rbcd(
    conn: &mut ConnectionHandler,
    target: &str,
    service: &str,
) -> anyhow::Result<()> {
    let ldap = conn.ldap().await?;

    let service_sid_str = ldap.resolve_sid(service).await?;
    let service_sid = Sid::from_string(&service_sid_str)?;

    let mut sd = ldap.get_sd(target, "msDS-AllowedToActOnBehalfOfOtherIdentity", 0).await?;

    let mask = access_control::AccessMask::DS_CONTROL_ACCESS.bits();
    utils::del_right(&mut sd, &service_sid, mask, None);

    let dn = ldap.dn_resolve(target).await?;
    let sd_bytes = sd.to_bytes();
    ldap.modify_replace_bin(&dn, "msDS-AllowedToActOnBehalfOfOtherIdentity", vec![sd_bytes]).await?;

    println!("{} can no longer impersonate users on {} via S4U2Proxy", service, target);
    Ok(())
}

async fn remove_shadow_credentials(
    conn: &mut ConnectionHandler,
    target: &str,
    key_hash: Option<&str>,
) -> anyhow::Result<()> {
    let ldap = conn.ldap().await?;
    let dn = ldap.dn_resolve(target).await?;

    // Read current values
    let entries = ldap
        .search(
            &dn,
            "(objectClass=*)",
            crate::network::LdapScope::Base,
            vec!["msDS-KeyCredentialLink"],
        )
        .await?;
    let current_keys: Vec<String> = entries
        .first()
        .and_then(|e| e.attrs.get("msDS-KeyCredentialLink"))
        .cloned()
        .unwrap_or_default();

    if current_keys.is_empty() {
        println!("No KeyCredentialLink entries on {}", target);
        return Ok(());
    }

    if let Some(hash) = key_hash {
        // Remove only the entry matching the given hash
        // The hash is in the binary blob; we'd need to parse each entry
        // For now, filter by checking if the hex blob contains the hash substring
        let new_keys: Vec<&str> = current_keys
            .iter()
            .filter(|k| !k.to_lowercase().contains(&hash.to_lowercase()))
            .map(|s| s.as_str())
            .collect();

        let removed = current_keys.len() - new_keys.len();
        if removed == 0 {
            println!("No KeyCredentialLink entry matching hash {} found", hash);
            return Ok(());
        }

        ldap.modify_replace(&dn, "msDS-KeyCredentialLink", new_keys)
            .await?;
        println!(
            "Removed {} KeyCredentialLink entry/entries matching {} from {}",
            removed, hash, target
        );
    } else {
        // Remove all
        ldap.modify_replace(&dn, "msDS-KeyCredentialLink", vec![])
            .await?;
        println!(
            "All {} KeyCredentialLink entries removed from {}",
            current_keys.len(),
            target
        );
    }

    Ok(())
}
