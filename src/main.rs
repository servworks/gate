use std::process::ExitCode;

use anyhow::Result;
use clap::{Parser, Subcommand};
use clap_complete::Shell;
use oath::cli::{
    AuthLoginArgs, AuthLogoutArgs, GlobalArgs, emit_output, exit_code_for_error, print_completions,
    print_kv, run_standard_login, run_standard_logout,
};
use tracing_forest::ForestLayer;
use tracing_subscriber::{fmt, prelude::*};

use gate::{
    client::{
        config::GATE_APP,
        idm::{self, IdmCommand},
        login::{self, AuthCommand},
        policy::{self, PolicyCommand},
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
    propagate_version = true,
    about = "Servworks identity provider, post-quantum JWS authority, and forward-auth gateway"
)]
struct Cli {
    #[command(flatten)]
    global: GlobalArgs,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Run the gate identity and auth hub server
    Serve(ServeArgs),
    /// Local server administration utilities
    Admin {
        #[command(subcommand)]
        command: AdminCommand,
    },
    /// Authentication, profiles, tokens, SSH keys, and service discovery
    Auth {
        #[command(subcommand)]
        command: AuthCommand,
    },
    /// Manage Kanidm group -> Servworks claims policies
    Policy {
        #[command(subcommand)]
        command: PolicyCommand,
    },
    /// Manage embedded Kanidm users, groups, and OAuth2 clients
    Idm {
        #[command(subcommand)]
        command: IdmCommand,
    },
    /// System diagnostics, OpenAPI schema, and shell completions
    System {
        #[command(subcommand)]
        command: SystemCommand,
    },
    #[command(hide = true)]
    Login(AuthLoginArgs),
    #[command(hide = true)]
    Logout(AuthLogoutArgs),
    #[command(hide = true)]
    Whoami,
    #[command(name = "gen-completions", hide = true)]
    GenCompletions { shell: Shell },
}

#[derive(Debug, Subcommand)]
enum SystemCommand {
    /// Check server health (/healthz and /readyz)
    Health,
    /// Fetch OpenAPI 3.1 schema (/api/v1/schema)
    Schema,
    /// Generate shell completions
    Completions { shell: Shell },
}

fn init_tracing(is_server: bool, json_logs: bool) {
    let filter = gate::server::kanidm::kanidm_tracing_filter("info");
    if !is_server {
        tracing_subscriber::registry()
            .with(filter)
            .with(ForestLayer::sink())
            .with(fmt::layer().with_writer(std::io::stderr))
            .init();
    } else if json_logs {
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

async fn run(cli: Cli) -> Result<()> {
    if let Commands::GenCompletions { shell }
    | Commands::System {
        command: SystemCommand::Completions { shell },
    } = cli.command
    {
        print_completions::<Cli>("gate", shell);
        return Ok(());
    }

    let is_server = matches!(cli.command, Commands::Serve(_));
    init_tracing(
        is_server,
        is_server
            && oath::observability::resolve_log_format("GATE")
                == oath::observability::LogFormat::Json,
    );

    let g = &cli.global;
    match cli.command {
        Commands::Serve(args) => serve::run(g, args).await,
        Commands::Admin { command } => admin::run(g, command).await,
        Commands::Auth { command } => login::run_auth(g, command).await,
        Commands::Policy { command } => {
            let api = g.api_client(GATE_APP, "gate").await?;
            policy::run(&api, g, command).await
        }
        Commands::Idm { command } => {
            let api = g.api_client(GATE_APP, "gate").await?;
            idm::run(&api, g, command).await
        }
        Commands::System { command } => match command {
            SystemCommand::Health => {
                let api = g.api_client(GATE_APP, "gate").await?;
                let health = api.get_json("/healthz").await?;
                let ready = api
                    .get_json("/readyz")
                    .await
                    .unwrap_or_else(|_| serde_json::json!({"status": "degraded"}));
                let out = serde_json::json!({ "healthz": health, "readyz": ready });
                emit_output(g, &out, |fmt| {
                    print_kv(
                        &[
                            (
                                "Health",
                                health["status"].as_str().unwrap_or("ok").to_owned(),
                            ),
                            (
                                "Ready",
                                ready["status"].as_str().unwrap_or("unknown").to_owned(),
                            ),
                        ],
                        fmt,
                    );
                })
            }
            SystemCommand::Schema => {
                let api = g.api_client(GATE_APP, "gate").await?;
                let val = api.get_json("/api/v1/schema").await?;
                println!("{}", serde_json::to_string_pretty(&val)?);
                Ok(())
            }
            SystemCommand::Completions { .. } => unreachable!(),
        },
        Commands::Login(args) => {
            run_standard_login(GATE_APP, g, &args, "servworks-login:gate", true).await
        }
        Commands::Logout(args) => run_standard_logout(GATE_APP, g, &args).await,
        Commands::Whoami => {
            let api = g.api_client(GATE_APP, "gate").await?;
            login::run_whoami(&api, g).await
        }
        Commands::GenCompletions { .. } => unreachable!(),
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    oath::tls::install_pq_crypto_provider();
    let cli = Cli::parse();
    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let code = exit_code_for_error(&err);
            eprintln!("error: {err:#}");
            ExitCode::from(code as u8)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_definition_is_valid_and_within_slot_budget() {
        let cmd = Cli::command();
        cmd.clone().debug_assert();
        let visible = cmd
            .get_subcommands()
            .filter(|s| !s.is_hide_set() && s.get_name() != "help")
            .count();
        assert!(visible <= 6, "gate visible top-level slots = {visible}");
    }
}
