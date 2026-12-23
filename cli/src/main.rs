use clap::{Parser, Subcommand};
use envi::{agent, commands};

#[derive(Parser)]
#[command(name = "envi", about = "Encrypted team secret manager", version)]
struct Cli {
    /// Print diagnostic warnings (sync retries, discarded documents, timeouts) to stderr
    #[arg(short, long, global = true)]
    verbose: bool,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Set up a new vault or join an existing one
    Setup {
        /// Accept an invite token directly
        invite: Option<String>,
    },
    /// Open the TUI dashboard
    Ui,
    /// Inject secrets into a subprocess
    Exec {
        /// Filter by tag (default: from .envi file)
        #[arg(short, long)]
        tag: Option<String>,
        /// Select vault by name (skips interactive prompt when multiple vaults exist)
        #[arg(short, long)]
        vault: Option<String>,
        /// Print env vars that would be injected without running
        #[arg(long)]
        dry_run: bool,
        /// Substitute {NAME} and {NAME_AS_FILE_PATH} tokens in command arguments
        #[arg(short = 'T', long)]
        template: bool,
        /// Command to run
        #[arg(last = true)]
        cmd: Vec<String>,
    },
    /// Sync the vault manually
    #[command(name = "force-sync")]
    ForceSync,
    /// Clear cached credentials and stop the key agent
    Logout,
    /// Forget a vault on this device (config, cache, unlocked key). Membership is kept
    #[command(name = "remove-vault")]
    RemoveVault {
        /// Vault name (prompts to pick one when omitted and several exist)
        name: Option<String>,
        /// Skip the confirmation prompt
        #[arg(short, long)]
        yes: bool,
    },
    /// Remove all local data (cache, config, agent)
    Wipe,
    #[command(hide = true)]
    Agent {
        /// Start the agent server (internal, do not use directly)
        #[arg(long, hide = true)]
        serve: bool,
        /// Stop the running agent
        #[arg(long)]
        kill: bool,
    },
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    lib::log::set_warnings_enabled(cli.verbose);

    let result = match cli.command.unwrap_or(Command::Ui) {
        Command::Setup { invite } => commands::setup::run(invite).await,
        Command::Ui => commands::ui::run().await,
        Command::Exec {
            tag,
            vault,
            dry_run,
            template,
            cmd,
        } => commands::exec::exec(tag, vault, dry_run, template, cmd).await,
        Command::ForceSync => commands::sync::run().await,
        Command::Logout => agent::run(false, true).await,
        Command::RemoveVault { name, yes } => commands::remove_vault::run(name, yes).await,
        Command::Wipe => commands::clear::run().await,
        Command::Agent { serve, kill } => agent::run(serve, kill).await,
    };

    if let Err(e) = result {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
