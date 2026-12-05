use clap::Subcommand;
use tracing::warn;

use crate::connection::ConnectionHandler;
use crate::formatters::access_control;
use crate::formatters::ldap_types::Sid;

#[derive(Subcommand)]
pub enum SetCommand {
    /// Add/Replace/Delete a target's attribute
    Object {
        /// sAMAccountName, DN or SID of the target
        target: String,
        /// Name of the attribute
        attribute: String,
        /// Values to set (omit to delete attribute)
        #[arg(short)]
        v: Vec<String>,
        /// Send values as-is without encoding
        #[arg(long, default_value_t = false)]
        raw: bool,
    },
    /// Change target ownership
    Owner {
        /// sAMAccountName, DN or SID of the target
        target: String,
        /// sAMAccountName, DN or SID of the new owner
        owner: String,
    },
    /// Change password of a user/computer
    Password {
        /// sAMAccountName, DN or SID of the target
        target: String,
        /// New password
        newpass: String,
        /// Old password (required without "change password" permission)
        #[arg(long)]
        oldpass: Option<String>,
    },
}

pub async fn run(cmd: &SetCommand, conn: &mut ConnectionHandler) -> anyhow::Result<()> {
    match cmd {
        SetCommand::Object {
            target,
            attribute,
            v,
            raw,
        } => set_object(conn, target, attribute, v, *raw).await,
        SetCommand::Owner { target, owner } => set_owner(conn, target, owner).await,
        SetCommand::Password {
            target,
            newpass,
            oldpass,
        } => set_password(conn, target, newpass, oldpass.as_deref()).await,
    }
}

async fn set_object(
    conn: &mut ConnectionHandler,
    target: &str,
    attribute: &str,
    values: &[String],
    _raw: bool,
) -> anyhow::Result<()> {
    let ldap = conn.ldap().await?;
    let dn = ldap.dn_resolve(target).await?;

    if values.is_empty() {
        // Delete attribute
        ldap.modify_replace(&dn, attribute, vec![]).await?;
    } else {
        let str_refs: Vec<&str> = values.iter().map(|s| s.as_str()).collect();
        ldap.modify_replace(&dn, attribute, str_refs).await?;
    }

    println!("{}'s {} has been updated", target, attribute);
    Ok(())
}

async fn set_owner(
    conn: &mut ConnectionHandler,
    target: &str,
    owner: &str,
) -> anyhow::Result<()> {
    let ldap = conn.ldap().await?;

    let new_sid_str = ldap.resolve_sid(owner).await?;
    let new_sid = Sid::from_string(&new_sid_str)?;

    let mut sd = ldap.get_sd(
        target,
        "nTSecurityDescriptor",
        access_control::OWNER_SECURITY_INFORMATION,
    ).await?;

    if let Some(ref old_sid) = sd.owner_sid {
        if *old_sid == new_sid {
            warn!("{} is already the owner, no modification will be made", new_sid_str);
            return Ok(());
        }
        let old_str = old_sid.to_string();
        sd.owner_sid = Some(new_sid);
        ldap.set_sd(
            target,
            "nTSecurityDescriptor",
            &sd,
            access_control::OWNER_SECURITY_INFORMATION,
        ).await?;
        println!("Old owner {} is now replaced by {} on {}", old_str, owner, target);
    } else {
        sd.owner_sid = Some(new_sid);
        ldap.set_sd(
            target,
            "nTSecurityDescriptor",
            &sd,
            access_control::OWNER_SECURITY_INFORMATION,
        ).await?;
        println!("{} is now the owner of {}", owner, target);
    }

    Ok(())
}

pub fn encode_password(pass: &str) -> Vec<u8> {
    let quoted = format!("\"{}\"", pass);
    quoted.encode_utf16().flat_map(|c| c.to_le_bytes()).collect()
}

async fn set_password(
    conn: &mut ConnectionHandler,
    target: &str,
    newpass: &str,
    oldpass: Option<&str>,
) -> anyhow::Result<()> {
    let ldap = conn.ldap().await?;
    let dn = ldap.dn_resolve(target).await?;

    let new_bytes = encode_password(newpass);

    if let Some(old) = oldpass {
        let old_bytes = encode_password(old);
        ldap.modify_delete_bin(&dn, "unicodePwd", vec![old_bytes])
            .await?;
        ldap.modify_add_bin(&dn, "unicodePwd", vec![new_bytes])
            .await?;
    } else {
        ldap.modify_replace_bin(&dn, "unicodePwd", vec![new_bytes])
            .await?;
    }

    println!("Password changed successfully!");
    Ok(())
}
