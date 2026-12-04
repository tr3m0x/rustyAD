use clap::Subcommand;
use tracing::info;

use crate::connection::ConnectionHandler;

#[derive(Subcommand)]
pub enum MoveCommand {
    /// Move an object to a new parent container/OU
    Object {
        /// sAMAccountName, DN or SID of the object to move
        target: String,
        /// DN of the destination container or OU
        new_parent: String,
    },
}

pub async fn run(cmd: &MoveCommand, conn: &mut ConnectionHandler) -> anyhow::Result<()> {
    match cmd {
        MoveCommand::Object { target, new_parent } => {
            move_object(conn, target, new_parent).await
        }
    }
}

async fn move_object(
    conn: &mut ConnectionHandler,
    target: &str,
    new_parent: &str,
) -> anyhow::Result<()> {
    // ldap3 doesn't expose modifyDN directly on the high-level Ldap type,
    // but we can use the extended modify_dn operation.
    // For now, we simulate via distinguishedName replace (which bloodyAD also uses).
    let ldap = conn.ldap().await?;
    let target_dn = ldap.dn_resolve(target).await?;

    let rdn = target_dn
        .split(',')
        .next()
        .unwrap_or(&target_dn)
        .to_string();
    let new_dn = format!("{},{}", rdn, new_parent);

    ldap.modify_replace(&target_dn, "distinguishedName", vec![&new_dn])
        .await?;

    info!("{} moved to {}", target, new_parent);
    Ok(())
}
