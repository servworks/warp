pub mod args;
pub mod cmds;
pub mod cmds_auth;
pub mod cmds_bootstrap;
pub mod cmds_device_admin;
pub mod cmds_direct;
pub mod cmds_infra;
pub mod cmds_org;
pub mod cmds_policy;
pub mod cmds_posture;
pub mod cmds_send;
pub mod cmds_ssh;
pub mod cmds_system;
mod known_hosts;
mod output;
pub mod server_config;
mod state;

use oath::cli::{GlobalArgs, emit_output, print_kv};
use serde_json::json;

pub async fn run_node(
    command: args::NodeCommand,
    state_dir: Option<&str>,
    json_logs: bool,
    global: &GlobalArgs,
) -> anyhow::Result<()> {
    let quiet = !matches!(
        command,
        args::NodeCommand::Enroll(_) | args::NodeCommand::Reset(_)
    );
    if !quiet || std::env::var_os("RUST_LOG").is_some() {
        args::init_logging(json_logs);
    }

    match command {
        args::NodeCommand::Enroll(a) => cmds_bootstrap::run_enroll(a, state_dir, global).await,
        args::NodeCommand::Up => cmds::run_up(state_dir, global).await,
        args::NodeCommand::Down => cmds::run_down(state_dir, global).await,
        args::NodeCommand::Status(a) => cmds::run_status(a, state_dir, global).await,
        args::NodeCommand::Ping(a) => cmds::run_ping(a, state_dir, global).await,
        args::NodeCommand::Dns(a) => {
            let sd = match a.command {
                Some(args::DnsCommand::Status(s)) => s.state_dir.or(a.state_dir),
                None => a.state_dir,
            };
            cmds::run_dns_status(cmds::DnsStatusArgs { state_dir: sd }, state_dir, global).await
        }
        args::NodeCommand::Route { command } => match command {
            args::RouteCommand::Ls(a) => cmds::run_route_list(a, state_dir, global).await,
            args::RouteCommand::Add(a) => cmds::run_route_add(a, state_dir, global).await,
        },
        args::NodeCommand::Diag(a) => cmds::run_diag(a, state_dir, global).await,
        args::NodeCommand::Netcheck(a) => cmds::run_netcheck(a, state_dir, global).await,
        args::NodeCommand::Service { command } => run_service(command, state_dir, global),
        args::NodeCommand::Reload(a) => cmds::run_reload(a, state_dir, global).await,
        args::NodeCommand::Validate(a) => cmds::run_validate(a, state_dir, global).await,
        args::NodeCommand::Reset(a) => cmds_bootstrap::run_reset(a, state_dir, global).await,
        args::NodeCommand::Events(a) => cmds::run_events(a, state_dir, global).await,
        args::NodeCommand::Update(a) => cmds::run_update(a, state_dir, global).await,
    }
}

fn run_service(
    cmd: args::ServiceCommand,
    state_dir: Option<&str>,
    global: &GlobalArgs,
) -> anyhow::Result<()> {
    match cmd {
        args::ServiceCommand::Install => {
            crate::client::service::install(state_dir)?;
            emit_output(global, &json!({ "action": "install", "ok": true }), |fmt| {
                print_kv(&[("Service", "installed".into())], fmt);
            })
        }
        args::ServiceCommand::Uninstall => {
            crate::client::service::uninstall()?;
            emit_output(
                global,
                &json!({ "action": "uninstall", "ok": true }),
                |fmt| print_kv(&[("Service", "uninstalled".into())], fmt),
            )
        }
        args::ServiceCommand::Start => {
            crate::client::service::start(state_dir)?;
            emit_output(global, &json!({ "action": "start", "ok": true }), |fmt| {
                print_kv(&[("Service", "started".into())], fmt);
            })
        }
        args::ServiceCommand::Stop => {
            crate::client::service::stop(state_dir)?;
            emit_output(global, &json!({ "action": "stop", "ok": true }), |fmt| {
                print_kv(&[("Service", "stopped".into())], fmt);
            })
        }
        args::ServiceCommand::Restart => {
            crate::client::service::restart(state_dir)?;
            emit_output(global, &json!({ "action": "restart", "ok": true }), |fmt| {
                print_kv(&[("Service", "restarted".into())], fmt);
            })
        }
        args::ServiceCommand::Status => {
            if global.is_json() {
                let p = crate::client::service::probe();
                emit_output(
                    global,
                    &json!({
                        "installed": p.installed,
                        "active": p.active,
                        "state": p.state,
                    }),
                    |_| {},
                )
            } else {
                crate::client::service::status()
            }
        }
    }
}

pub async fn run_mesh(
    command: args::MeshCommand,
    state_dir: Option<&str>,
    json_logs: bool,
    global: &GlobalArgs,
) -> anyhow::Result<()> {
    if std::env::var_os("RUST_LOG").is_some() {
        args::init_logging(json_logs);
    }
    match command {
        args::MeshCommand::Share { command } => cmds::run_share(command, state_dir, global).await,
        args::MeshCommand::Tunnel { command } => {
            cmds::run_mesh_tunnel(command, state_dir, global).await
        }
        args::MeshCommand::Ssh { command } => {
            cmds_ssh::run_mesh_ssh(command, state_dir, global).await
        }
        args::MeshCommand::Send { command } => cmds_send::run(command, state_dir, global).await,
        args::MeshCommand::Direct { command } => {
            cmds_direct::run_direct(command, state_dir, global).await
        }
    }
}
