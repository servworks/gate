use std::path::PathBuf;

use anyhow::Result;
use clap::{CommandFactory, Parser, Subcommand};
use clap_complete::{Shell, generate};
use tracing_forest::ForestLayer;
use tracing_subscriber::{fmt, prelude::*};

use gate::{
    client::{
        config::{ClientConfig, GATE_APP, default_config_path},
        http::ApiClient,
        idm::{self, GroupCommand, Oauth2Command, UserCommand},
        login::{self, LoginArgs},
        policy::{self, PolicyCommand},
        ssh_key::{self, SshKeyCommand},
        token::{self, TokenCommand},
    },
    server::{
        admin::{self, AdminCommand},
        serve::{self, ServeArgs},
    },
};

#[derive(Debug, Parser)]
#[command(
    name = "gate",
    version,
    about = "Servworks identity provider, post-quantum JWS authority, and forward-auth gateway"
)]
struct Cli {
    /// Config file path (server TOML for serve/admin, client config for client commands)
    #[arg(short = 'f', long = "config", global = true)]
    config: Option<PathBuf>,

    /// Server profile name override for client commands
    #[arg(long = "server", global = true)]
    server: Option<String>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Run the gate identity and auth hub server
    Serve(ServeArgs),
    /// Server administration utilities
    Admin {
        #[command(subcommand)]
        command: AdminCommand,
    },
    /// Authenticate and store a server profile
    Login(LoginArgs),
    /// Switch the default server profile
    Use { name: String },
    /// Show the authenticated identity on the selected server
    Whoami,
    /// Manage registered SSH keys for `gate login --ssh`
    #[command(name = "ssh-key")]
    SshKey {
        #[command(subcommand)]
        command: SshKeyCommand,
    },
    /// Mint, list, and revoke cross-service PQ JWS tokens
    Token {
        #[command(subcommand)]
        command: TokenCommand,
    },
    /// Manage Kanidm group -> Servworks claims policies
    Policy {
        #[command(subcommand)]
        command: PolicyCommand,
    },
    /// Manage Kanidm person accounts
    User {
        #[command(subcommand)]
        command: UserCommand,
    },
    /// Manage Kanidm groups
    Group {
        #[command(subcommand)]
        command: GroupCommand,
    },
    /// Manage Kanidm OAuth2 / OIDC clients
    Oauth2 {
        #[command(subcommand)]
        command: Oauth2Command,
    },
    #[command(name = "gen-completions", hide = true)]
    GenCompletions { shell: Shell },
}

fn init_tracing(json_logs: bool) {
    let filter = gate::server::kanidm::kanidm_tracing_filter("info");
    if json_logs {
        tracing_subscriber::registry()
            .with(filter)
            .with(ForestLayer::sink())
            .with(fmt::layer().json())
            .init();
    } else {
        tracing_subscriber::registry()
            .with(filter)
            .with(ForestLayer::sink())
            .with(fmt::layer())
            .init();
    }
}

fn load_api_client(cfg_override: Option<PathBuf>, server: Option<&str>) -> Result<ApiClient> {
    let path = match cfg_override {
        Some(p) => p,
        None => default_config_path()?,
    };
    let cfg = ClientConfig::load(&path)?;
    let profile = cfg.selected(GATE_APP, server)?;
    ApiClient::from_profile(&profile)
}

#[tokio::main]
async fn main() -> Result<()> {
    oath::tls::install_pq_crypto_provider();

    let cli = Cli::parse();

    if let Commands::GenCompletions { shell } = cli.command {
        let mut cmd = Cli::command();
        generate(shell, &mut cmd, "gate", &mut std::io::stdout());
        return Ok(());
    }

    let is_server = matches!(cli.command, Commands::Serve(_));
    init_tracing(
        is_server
            && oath::observability::resolve_log_format("GATE")
                == oath::observability::LogFormat::Json,
    );

    match cli.command {
        Commands::Serve(args) => serve::run(cli.config, args).await,
        Commands::Admin { command } => admin::run(cli.config, command).await,
        Commands::Login(args) => {
            let path = match cli.config {
                Some(p) => p,
                None => default_config_path()?,
            };
            login::run_login(&path, args).await
        }
        Commands::Use { name } => {
            let path = match cli.config {
                Some(p) => p,
                None => default_config_path()?,
            };
            login::run_use(&path, &name)
        }
        Commands::Whoami => {
            let api = load_api_client(cli.config, cli.server.as_deref())?;
            login::run_whoami(&api).await
        }
        Commands::SshKey { command } => {
            let api = load_api_client(cli.config, cli.server.as_deref())?;
            ssh_key::run(&api, command).await
        }
        Commands::Token { command } => {
            let api = load_api_client(cli.config, cli.server.as_deref())?;
            token::run(&api, command).await
        }
        Commands::Policy { command } => {
            let api = load_api_client(cli.config, cli.server.as_deref())?;
            policy::run(&api, command).await
        }
        Commands::User { command } => {
            let api = load_api_client(cli.config, cli.server.as_deref())?;
            idm::run_user(&api, command).await
        }
        Commands::Group { command } => {
            let api = load_api_client(cli.config, cli.server.as_deref())?;
            idm::run_group(&api, command).await
        }
        Commands::Oauth2 { command } => {
            let api = load_api_client(cli.config, cli.server.as_deref())?;
            idm::run_oauth2(&api, command).await
        }
        Commands::GenCompletions { .. } => unreachable!(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }
}
