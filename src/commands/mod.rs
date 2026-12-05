pub mod get;
pub mod set;
pub mod add;
pub mod remove;
pub mod move_obj;

use clap::{Parser, Subcommand};

use crate::connection::ConnectionHandler;

#[derive(Parser)]
#[command(name = "rustyad", about = "AD Privesc Swiss Army Knife")]
pub struct Cli {
    /// Domain used for NTLM authentication
    #[arg(short, long)]
    pub domain: Option<String>,

    /// Username used for NTLM authentication
    #[arg(short, long)]
    pub username: Option<String>,

    /// Password or LMHASH:NTHASH for NTLM, password or key for Kerberos
    #[arg(short, long)]
    pub password: Option<String>,

    /// Enable Kerberos authentication (optional value: -k=ccache=/path)
    #[arg(short, long, num_args = 0..=1, require_equals = true)]
    pub kerberos: Option<Vec<String>>,

    /// Format for --password or -k keyfile
    #[arg(short, long, default_value = "default")]
    pub format: String,

    /// Schannel/PKINIT certificate "key_path:cert_path"
    #[arg(short, long)]
    pub certificate: Option<String>,

    /// Use LDAPS (-s), simple bind (-ss), no signing (-sss)
    #[arg(short, long, action = clap::ArgAction::Count)]
    pub secure: u8,

    /// Hostname or IP of the DC
    #[arg(short = 'H', long)]
    pub host: String,

    /// IP of the DC (useful if --host can't resolve)
    #[arg(short = 'i', long)]
    pub dc_ip: Option<String>,

    /// IP of DNS to resolve AD names
    #[arg(long)]
    pub dns: Option<String>,

    /// Connection timeout in seconds
    #[arg(short, long)]
    pub timeout: Option<u64>,

    /// Connect to Global Catalog
    #[arg(long, default_value_t = false)]
    pub gc: bool,

    /// Output verbosity
    #[arg(short, long, default_value = "INFO")]
    pub verbose: String,

    /// Output results in JSON format
    #[arg(long, default_value_t = false)]
    pub json: bool,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand)]
pub enum Commands {
    /// [GET] function category
    Get {
        #[command(subcommand)]
        action: get::GetCommand,
    },
    /// [SET] function category
    Set {
        #[command(subcommand)]
        action: set::SetCommand,
    },
    /// [ADD] function category
    Add {
        #[command(subcommand)]
        action: add::AddCommand,
    },
    /// [REMOVE] function category
    Remove {
        #[command(subcommand)]
        action: remove::RemoveCommand,
    },
    /// [MOVE] function category
    Move {
        #[command(subcommand)]
        action: move_obj::MoveCommand,
    },
}

pub async fn dispatch(cli: &Cli, mut conn: ConnectionHandler) -> anyhow::Result<()> {
    let result = match &cli.command {
        Commands::Get { action } => get::run(action, &mut conn).await,
        Commands::Set { action } => set::run(action, &mut conn).await,
        Commands::Add { action } => add::run(action, &mut conn).await,
        Commands::Remove { action } => remove::run(action, &mut conn).await,
        Commands::Move { action } => move_obj::run(action, &mut conn).await,
    };
    conn.close().await;
    result
}

pub async fn dispatch_json(cli: &Cli, mut conn: ConnectionHandler) -> anyhow::Result<()> {
    let result = match &cli.command {
        Commands::Get { action } => get::run_json(action, &mut conn).await,
        Commands::Set { action } => set::run(action, &mut conn).await,
        Commands::Add { action } => add::run(action, &mut conn).await,
        Commands::Remove { action } => remove::run(action, &mut conn).await,
        Commands::Move { action } => move_obj::run(action, &mut conn).await,
    };
    conn.close().await;
    result
}
