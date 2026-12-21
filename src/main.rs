use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::Result;
use clap::{Args, Parser, Subcommand};
use clap_complete::Shell;
use oath::cli::{
    AuthLoginArgs, AuthLogoutArgs, GlobalArgs, emit_output, exit_code_for_error, print_completions,
    print_kv, run_standard_login, run_standard_logout,
};

use warp::client::agent::daemon::DaemonCli;
use warp::client::cli::args::{MeshCommand, NodeCommand};
use warp::client::cli::cmds_auth::{self, AuthCommand};
use warp::client::cli::cmds_device_admin::{self, DeviceCommand};
use warp::client::cli::cmds_infra::{self, InfraCommand};
use warp::client::cli::cmds_org::{self, OrgCommand};
use warp::client::cli::cmds_system::{self, SystemCommand};
use warp::client::cli::server_config::WARP_APP;
use warp::server::admin::{self, AdminArgs};
use warp::server::control::user_auth::SSH_LOGIN_NAMESPACE;
use warp::server::control::{self, ServeArgs};
use warp::server::edge::{self, EdgeArgs};
use warp::server::relay::{self, RelayArgs};

#[derive(Parser, Debug)]
#[command(
    name = "warp",
    about = "Warp mesh networking, public edges, relays, and control plane",
    version = env!("CARGO_PKG_VERSION"),
    propagate_version = true
)]
struct Cli {
    #[command(flatten)]
    global: GlobalArgs,

    #[arg(long, env = "WARP_STATE_DIR")]
    state_dir: Option<String>,

    #[arg(long, env = "WARP_JSON_LOGS")]
    json_logs: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Args, Debug)]
#[command(args_conflicts_with_subcommands = true)]
struct ServeDispatchArgs {
    #[command(subcommand)]
    target: Option<ServeTarget>,
    #[command(flatten)]
    control: ServeArgs,
}

#[derive(Subcommand, Debug)]
enum ServeTarget {
    /// Run the Warp control plane server
    Control(ServeArgs),
    /// Run or register a Warp public edge
    Edge(EdgeArgs),
    /// Run a Warp connectivity relay
    Relay(RelayArgs),
    /// Run the Warp local mesh agent daemon
    Agent(DaemonCli),
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Run Warp daemons (control plane by default, or control|edge|relay|agent)
    Serve(Box<ServeDispatchArgs>),
    /// Local control-plane DB migrations, key generation, CA rotation, and config validation
    Admin(AdminArgs),
    /// Authentication, profiles, SSH keys, and PQ tokens
    Auth {
        #[command(subcommand)]
        command: AuthCommand,
    },
    /// Local mesh node lifecycle, diagnostics, DNS, routing, and service management
    Node {
        #[command(subcommand)]
        command: NodeCommand,
    },
    /// Mesh sharing, public tunnels, SSH, file send, and direct P2P networking
    Mesh {
        #[command(subcommand)]
        command: MeshCommand,
    },
    /// Manage organizations, networks, domains, users, groups, roles, and API keys
    Org {
        #[command(subcommand)]
        command: OrgCommand,
    },
    /// Manage enrolled devices, labels, tags, posture, and enrollment tokens
    Device {
        #[command(subcommand)]
        command: DeviceCommand,
    },
    /// Manage edges, relays, tunnels, routes, serves, policies, SSH, transfers, and audit logs
    Infra {
        #[command(subcommand)]
        command: InfraCommand,
    },
    /// System health, stats, inventory snapshot, OpenAPI schema, and shell completions
    System {
        #[command(subcommand)]
        command: SystemCommand,
    },
    #[command(hide = true)]
    Edge(EdgeArgs),
    #[command(hide = true)]
    Relay(RelayArgs),
    #[command(hide = true)]
    Agent(DaemonCli),
    #[command(name = "check-config", hide = true)]
    CheckConfig {
        #[arg(long = "file", env = "WARP_SERVER_CONFIG")]
        file: Option<PathBuf>,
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

fn main() -> ExitCode {
    oath::tls::install_pq_crypto_provider();

    #[cfg(windows)]
    warp::client::service::setup_elevation_capture();

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("failed to create tokio runtime: {e}");
            return ExitCode::FAILURE;
        }
    };

    match rt.block_on(async_main()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            let code = exit_code_for_error(&e);
            eprintln!("error: {e:#}");
            ExitCode::from(code as u8)
        }
    }
}

async fn run_control_serve(
    mut args: ServeArgs,
    global: &GlobalArgs,
    json_logs: bool,
) -> Result<()> {
    if let Some(cfg) = global.config.clone() {
        args.config = Some(cfg);
    }
    args.json_logs |= json_logs;
    control::run_serve(args).await
}

async fn run_edge(mut args: EdgeArgs, global: &GlobalArgs, json_logs: bool) -> Result<()> {
    args.json_logs |= json_logs;
    args.apply_global_token(global.token.clone());
    edge::run_cli(args).await
}

async fn run_relay(mut args: RelayArgs, global: &GlobalArgs) -> Result<()> {
    args.apply_globals(global.config.clone(), global.token.clone());
    relay::run_cli(args).await
}

async fn run_agent(mut args: DaemonCli, state_dir: Option<&str>, json_logs: bool) -> Result<()> {
    if args.state_dir.is_none() {
        args.state_dir = state_dir.map(str::to_string);
    }
    args.json_logs |= json_logs;
    warp::client::agent::run_daemon(args).await
}

async fn async_main() -> Result<()> {
    #[cfg(windows)]
    let cli = Cli::parse_from(warp::client::service::args_for_clap());
    #[cfg(not(windows))]
    let cli = Cli::parse();

    if let Command::GenCompletions { shell }
    | Command::System {
        command: SystemCommand::Completions { shell },
    } = cli.command
    {
        print_completions::<Cli>("warp", shell);
        return Ok(());
    }

    let g = &cli.global;
    let state_dir = cli.state_dir.as_deref();

    match cli.command {
        Command::Serve(dispatch) => match dispatch.target {
            None => run_control_serve(dispatch.control, g, cli.json_logs).await,
            Some(ServeTarget::Control(args)) => run_control_serve(args, g, cli.json_logs).await,
            Some(ServeTarget::Edge(args)) => run_edge(args, g, cli.json_logs).await,
            Some(ServeTarget::Relay(args)) => run_relay(args, g).await,
            Some(ServeTarget::Agent(args)) => run_agent(args, state_dir, cli.json_logs).await,
        },
        Command::Edge(args) => run_edge(args, g, cli.json_logs).await,
        Command::Relay(args) => run_relay(args, g).await,
        Command::Agent(args) => run_agent(args, state_dir, cli.json_logs).await,
        Command::CheckConfig { file } => {
            let path = g
                .config
                .clone()
                .or(file)
                .ok_or_else(|| anyhow::anyhow!("config path required; pass --config <path>"))?;
            let _ = warp::server::control::config::ServerFileConfig::load(&path)?;
            let out = serde_json::json!({ "ok": true, "config": path.display().to_string() });
            emit_output(g, &out, |fmt| {
                print_kv(&[("Config", format!("ok ({})", path.display()))], fmt);
            })
        }
        Command::Admin(args) => admin::run(args, g).await,
        Command::Auth { command } => cmds_auth::run_auth(g, command).await,
        Command::Node { command } => {
            warp::client::cli::run_node(command, state_dir, cli.json_logs, g).await
        }
        Command::Mesh { command } => {
            warp::client::cli::run_mesh(command, state_dir, cli.json_logs, g).await
        }
        Command::Org { command } => cmds_org::run_org(g, command).await,
        Command::Device { command } => cmds_device_admin::run_device(g, state_dir, command).await,
        Command::Infra { command } => cmds_infra::run_infra(g, state_dir, command).await,
        Command::System { command } => cmds_system::run_system(g, command).await,
        Command::Login(args) => {
            run_standard_login(WARP_APP, g, &args, SSH_LOGIN_NAMESPACE, false).await
        }
        Command::Logout(args) => run_standard_logout(WARP_APP, g, &args).await,
        Command::Whoami => cmds_auth::run_whoami(g).await,
        Command::GenCompletions { .. } => unreachable!(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_definition_is_valid_and_within_nine_slot_budget() {
        let cmd = Cli::command();
        cmd.clone().debug_assert();
        let visible: Vec<&str> = cmd
            .get_subcommands()
            .filter(|s| !s.is_hide_set() && s.get_name() != "help")
            .map(|s| s.get_name())
            .collect();
        assert!(
            visible.len() <= 9,
            "warp visible top-level slots ({}) exceeded 9: {:?}",
            visible.len(),
            visible
        );
        assert_eq!(
            visible,
            vec![
                "serve", "admin", "auth", "node", "mesh", "org", "device", "infra", "system"
            ]
        );
    }

    #[test]
    fn nixos_compat_and_hierarchical_commands_parse() {
        let id = "11111111-1111-7111-8111-000000000001";
        let cases: &[&[&str]] = &[
            &["warp", "serve"],
            &["warp", "serve", "--config", "/etc/warp.toml"],
            &["warp", "serve", "control", "--bind", "127.0.0.1:8080"],
            &[
                "warp",
                "serve",
                "edge",
                "run",
                "--https-bind",
                "127.0.0.1:8443",
            ],
            &["warp", "serve", "relay", "run", "--dev"],
            &["warp", "serve", "agent", "--ifname", "warp0"],
            &[
                "warp",
                "edge",
                "run",
                "--cert",
                "/tmp/c.pem",
                "--key",
                "/tmp/k.pem",
            ],
            &[
                "warp",
                "edge",
                "register",
                "--control-url",
                "https://cp.example",
                "--token",
                "we_123",
            ],
            &["warp", "relay", "run", "--config", "/etc/relay.toml"],
            &["warp", "agent"],
            &["warp", "check-config", "--config", "/etc/warp.toml"],
            &["warp", "admin", "db", "migrate"],
            &["warp", "admin", "gen-key", "--json"],
            &["warp", "admin", "ca", "rotate", "--org", "acme"],
            &[
                "warp",
                "admin",
                "check-config",
                "--config",
                "/etc/warp.toml",
            ],
            &[
                "warp",
                "auth",
                "login",
                "prod",
                "https://warp.example",
                "--web",
            ],
            &["warp", "auth", "logout", "--revoke", "--sso"],
            &["warp", "auth", "whoami", "--json"],
            &["warp", "auth", "status"],
            &["warp", "auth", "profile", "ls"],
            &[
                "warp",
                "auth",
                "ssh-key",
                "add",
                "laptop",
                "/tmp/id.pub",
                "--admin",
                "--org",
                "acme:rw",
                "--network",
                "prod:read",
            ],
            &[
                "warp", "auth", "token", "create", "--sub", "alice", "--org", "acme:rw",
            ],
            &["warp", "auth", "migrate-secrets"],
            &["warp", "login", "prod", "https://warp.example"],
            &["warp", "logout", "--revoke"],
            &["warp", "whoami", "--json"],
            &["warp", "node", "status", "--json"],
            &["warp", "node", "dns"],
            &["warp", "node", "route", "ls"],
            &["warp", "node", "events", "--json"],
            &["warp", "node", "update", "--check", "--json"],
            &["warp", "mesh", "share", "start", "8080"],
            &["warp", "mesh", "tunnel", "status", "--json"],
            &["warp", "mesh", "ssh", "connect", "db"],
            &["warp", "mesh", "send", "reject", "tr-1", "--json"],
            &["warp", "mesh", "direct", "request", "ls", "--json"],
            &["warp", "org", "ls", "--json"],
            &["warp", "org", "network", "validate", id],
            &["warp", "org", "domain", "ls"],
            &["warp", "org", "user", "ls"],
            &["warp", "org", "group", "ls"],
            &["warp", "org", "role", "ls"],
            &["warp", "org", "api-key", "ls"],
            &["warp", "device", "ls", "--json"],
            &["warp", "device", "posture", "rule", "ls"],
            &["warp", "device", "enroll-token", "ls"],
            &["warp", "infra", "edge", "ls"],
            &[
                "warp",
                "infra",
                "relay",
                "create",
                "--name",
                "r1",
                "--relay-url",
                "https://relay.example",
            ],
            &[
                "warp",
                "infra",
                "tunnel",
                "rule",
                "add",
                "--tunnel",
                id,
                "--kind",
                "path",
                "--match",
                "/api/*",
                "--target-port",
                "8080",
            ],
            &["warp", "infra", "route", "subnet", "ls"],
            &["warp", "infra", "serve", "ls"],
            &["warp", "infra", "policy", "diff", "/tmp/p.json", "--json"],
            &["warp", "infra", "policy", "drift", "/tmp/p.json", "--json"],
            &["warp", "infra", "policy", "history", "--json"],
            &["warp", "infra", "ssh-policy", "ls"],
            &["warp", "infra", "ssh-session", "recordings"],
            &[
                "warp",
                "infra",
                "transfer",
                "decide",
                id,
                "--decision",
                "accept",
            ],
            &["warp", "infra", "audit", "verify", "--org", "acme"],
            &["warp", "system", "health", "--json"],
            &["warp", "system", "stats", "--json"],
            &["warp", "system", "snapshot", "--json"],
            &["warp", "system", "schema"],
            &["warp", "system", "completions", "bash"],
            &["warp", "gen-completions", "zsh"],
        ];
        for argv in cases {
            Cli::try_parse_from(*argv)
                .unwrap_or_else(|e| panic!("failed to parse {:?}: {e}", argv));
        }
    }

    #[test]
    fn subcommands_propagate_version_flag() {
        let err = Cli::try_parse_from(["warp", "org", "--version"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::DisplayVersion);
    }
}
