use clap::Subcommand;


use crate::connection::ConnectionHandler;
use crate::formatters::access_control;
use crate::formatters::ldap_types::Sid;
use crate::utils;

#[derive(Subcommand)]
pub enum AddCommand {
    /// Add new computer
    Computer {
        /// Computer name (without trailing $)
        hostname: String,
        /// Password for computer
        newpass: String,
        /// Organizational Unit for computer
        #[arg(long, default_value = "DefaultOU")]
        ou: String,
    },
    /// Add a new user
    User {
        /// sAMAccountName for new user
        #[arg(name = "sAMAccountName")]
        sam: String,
        /// Password for new user
        newpass: String,
        /// Organizational Unit for new user
        #[arg(long, default_value = "DefaultOU")]
        ou: String,
    },
    /// Add DCSync right on domain to provided trustee
    Dcsync {
        /// sAMAccountName, DN or SID of the trustee
        trustee: String,
    },
    /// Give full control to trustee on target and descendants
    GenericAll {
        /// sAMAccountName, DN or SID of the target
        target: String,
        /// sAMAccountName, DN or SID of the trustee
        trustee: String,
    },
    /// Add a new member to a group
    GroupMember {
        /// sAMAccountName, DN or SID of the group
        group: String,
        /// sAMAccountName, DN or SID of the member
        member: String,
    },
    /// Add Resource Based Constraint Delegation
    Rbcd {
        /// sAMAccountName, DN or SID of the target
        target: String,
        /// sAMAccountName, DN or SID of the service account
        service: String,
    },
    /// Add a new DNS record
    DnsRecord {
        /// Hostname for the record
        name: String,
        /// DNS record data (IP, hostname, etc.)
        data: String,
        /// DNS record type
        #[arg(long, default_value = "A")]
        dnstype: String,
        /// DNS zone
        #[arg(long, default_value = "CurrentDomain")]
        zone: String,
        /// TTL in seconds
        #[arg(long, default_value_t = 300)]
        ttl: u32,
    },
    /// Add Key Credentials to target (Shadow Credentials)
    ShadowCredentials {
        /// sAMAccountName, DN or SID of the target
        target: String,
    },
    /// Add property flags to userAccountControl
    Uac {
        /// sAMAccountName, DN or SID of the target
        target: String,
        /// UAC flag names to add
        #[arg(short)]
        f: Vec<String>,
    },
}

pub async fn run(cmd: &AddCommand, conn: &mut ConnectionHandler) -> anyhow::Result<()> {
    match cmd {
        AddCommand::Computer {
            hostname,
            newpass,
            ou,
        } => add_computer(conn, hostname, newpass, ou).await,
        AddCommand::User { sam, newpass, ou } => add_user(conn, sam, newpass, ou).await,
        AddCommand::Dcsync { trustee } => add_dcsync(conn, trustee).await,
        AddCommand::GenericAll { target, trustee } => add_generic_all(conn, target, trustee).await,
        AddCommand::GroupMember { group, member } => add_group_member(conn, group, member).await,
        AddCommand::Rbcd { target, service } => add_rbcd(conn, target, service).await,
        AddCommand::DnsRecord {
            name,
            data,
            dnstype,
            zone: _,
            ttl: _,
        } => {
            println!("add dnsRecord: {} {} {} (not yet fully implemented)", name, dnstype, data);
            anyhow::bail!("add dnsRecord requires binary DNS record building — not yet implemented")
        }
        AddCommand::ShadowCredentials { target } => {
            println!(
                "add shadowCredentials: {} (not yet fully implemented)",
                target
            );
            anyhow::bail!(
                "add shadowCredentials requires KeyCredentialLink + PKINIT — not yet implemented"
            )
        }
        AddCommand::Uac { target, f } => add_uac(conn, target, f).await,
    }
}

async fn add_computer(
    conn: &mut ConnectionHandler,
    hostname: &str,
    newpass: &str,
    ou: &str,
) -> anyhow::Result<()> {
    let ldap = conn.ldap().await?;

    let container = if ou == "DefaultOU" {
        format!("CN=Computers,{}", ldap.domain_nc)
    } else {
        ou.to_string()
    };

    let dn = format!("CN={},{}", hostname, container);
    let sam = format!("{}$", hostname);
    let dns_name = format!("{}.{}", hostname, ldap.domain_name);
    let encoded_pass = crate::commands::set::encode_password(newpass);
    let spns = vec![
        format!("HOST/{}", hostname),
        format!("HOST/{}", dns_name),
        format!("RestrictedKrbHost/{}", hostname),
        format!("RestrictedKrbHost/{}", dns_name),
    ];

    let b = |s: &str| s.as_bytes().to_vec();
    ldap.add_entry_bin(
        &dn,
        vec![
            (
                "objectClass",
                vec![b("top"), b("person"), b("organizationalPerson"), b("user"), b("computer")],
            ),
            ("dnsHostName", vec![b(&dns_name)]),
            ("userAccountControl", vec![b("4096")]),
            ("servicePrincipalName", spns.iter().map(|s| b(s)).collect()),
            ("sAMAccountName", vec![b(&sam)]),
            ("unicodePwd", vec![encoded_pass]),
        ],
    )
    .await?;

    println!("{}$ created", hostname);
    Ok(())
}

async fn add_user(
    conn: &mut ConnectionHandler,
    sam: &str,
    newpass: &str,
    ou: &str,
) -> anyhow::Result<()> {
    let ldap = conn.ldap().await?;

    let container = if ou == "DefaultOU" {
        format!("CN=Users,{}", ldap.domain_nc)
    } else {
        ou.to_string()
    };

    let dn = format!("CN={},{}", sam, container);
    let encoded_pass = crate::commands::set::encode_password(newpass);

    let b = |s: &str| s.as_bytes().to_vec();
    ldap.add_entry_bin(
        &dn,
        vec![
            (
                "objectClass",
                vec![b("top"), b("person"), b("organizationalPerson"), b("user")],
            ),
            ("distinguishedName", vec![b(&dn)]),
            ("sAMAccountName", vec![b(sam)]),
            ("userAccountControl", vec![b("544")]),
            ("unicodePwd", vec![encoded_pass]),
        ],
    )
    .await?;

    println!("{} created", sam);
    Ok(())
}

async fn add_group_member(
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
    ldap.modify_add(&group_dn, "member", vec![&member_value])
        .await?;

    println!("{} added to {}", member, group);
    Ok(())
}

async fn add_uac(
    conn: &mut ConnectionHandler,
    target: &str,
    flags: &[String],
) -> anyhow::Result<()> {
    use crate::formatters::access_control::UacFlags;

    let ldap = conn.ldap().await?;
    let dn = ldap.dn_resolve(target).await?;

    // Read current UAC
    let entries = ldap
        .search(&dn, "(objectClass=*)", crate::network::LdapScope::Base, vec!["userAccountControl"])
        .await?;

    let old_uac: u32 = entries
        .first()
        .and_then(|e| e.attrs.get("userAccountControl"))
        .and_then(|v| v.first())
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);

    let mut new_uac = old_uac;
    for flag_name in flags {
        if let Some(flag) = UacFlags::parse_name(flag_name) {
            new_uac |= flag.bits();
        } else {
            anyhow::bail!("Unknown UAC flag: {}", flag_name);
        }
    }

    ldap.modify_replace(&dn, "userAccountControl", vec![&new_uac.to_string()])
        .await?;

    println!("{:?} property flags added to {}'s userAccountControl", flags, target);
    Ok(())
}

async fn add_dcsync(
    conn: &mut ConnectionHandler,
    trustee: &str,
) -> anyhow::Result<()> {
    let ldap = conn.ldap().await?;
    let domain_nc = ldap.domain_nc.clone();

    let trustee_sid_str = ldap.resolve_sid(trustee).await?;
    let trustee_sid = Sid::from_string(&trustee_sid_str)?;

    let mut sd = ldap.get_sd(&domain_nc, "nTSecurityDescriptor", access_control::DACL_SECURITY_INFORMATION).await?;

    let mask = access_control::AccessMask::DS_CONTROL_ACCESS.bits();
    utils::add_right(&mut sd, &trustee_sid, mask, None);

    ldap.set_sd(&domain_nc, "nTSecurityDescriptor", &sd, access_control::DACL_SECURITY_INFORMATION).await?;

    println!("{} is now able to DCSync", trustee);
    Ok(())
}

async fn add_generic_all(
    conn: &mut ConnectionHandler,
    target: &str,
    trustee: &str,
) -> anyhow::Result<()> {
    let ldap = conn.ldap().await?;

    let trustee_sid_str = ldap.resolve_sid(trustee).await?;
    let trustee_sid = Sid::from_string(&trustee_sid_str)?;

    let mut sd = ldap.get_sd(target, "nTSecurityDescriptor", access_control::DACL_SECURITY_INFORMATION).await?;

    let mask = access_control::AccessMask::FULL_CONTROL.bits();
    utils::add_right(&mut sd, &trustee_sid, mask, None);

    ldap.set_sd(target, "nTSecurityDescriptor", &sd, access_control::DACL_SECURITY_INFORMATION).await?;

    println!("{} has now GenericAll on {}", trustee, target);
    Ok(())
}

async fn add_rbcd(
    conn: &mut ConnectionHandler,
    target: &str,
    service: &str,
) -> anyhow::Result<()> {
    let ldap = conn.ldap().await?;

    let service_sid_str = ldap.resolve_sid(service).await?;
    let service_sid = Sid::from_string(&service_sid_str)?;

    // RBCD uses msDS-AllowedToActOnBehalfOfOtherIdentity with no SDFlags control (flag=0)
    let mut sd = ldap.get_sd(target, "msDS-AllowedToActOnBehalfOfOtherIdentity", 0).await?;

    let mask = access_control::AccessMask::DS_CONTROL_ACCESS.bits();
    utils::add_right(&mut sd, &service_sid, mask, None);

    let dn = ldap.dn_resolve(target).await?;
    let sd_bytes = sd.to_bytes();
    ldap.modify_replace_bin(&dn, "msDS-AllowedToActOnBehalfOfOtherIdentity", vec![sd_bytes]).await?;

    println!("{} can now impersonate users on {} via S4U2Proxy", service, target);
    Ok(())
}
