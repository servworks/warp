//! Direct-mode CLI via the Local API (`warp mesh direct ...`).

use crate::server::common::local_api::{
    DirectFirewallAddRequest, DirectInviteRequest, DirectKeepAliveRequest, DirectPolicySetRequest,
    NetworkCreateRequest, NetworkJoinRequest, NetworkLeaveRequest, NetworkUpgradeRequest,
};
use anyhow::Context;
use clap::{Args, Subcommand};
use oath::cli::{GlobalArgs, Table, emit_output, print_kv};
use serde_json::json;

use crate::client::cli::cmds::ipc_or_err;

#[derive(Subcommand, Debug)]
pub enum DirectCommand {
    /// Create a direct P2P mesh network
    Create(CreateArgs),
    /// Join a direct P2P mesh network using an invite code
    Join(JoinArgs),
    /// Leave a direct P2P mesh network
    Leave(LeaveArgs),
    /// Upgrade a direct mesh to a managed control plane
    Upgrade(UpgradeArgs),
    /// Generate an invite code for a direct mesh
    Invite(InviteArgs),
    /// Toggle keep-alive for a direct mesh peer
    #[command(name = "keep-alive")]
    KeepAlive(KeepAliveArgs),
    /// Manage pending join requests
    Request {
        #[command(subcommand)]
        command: DirectRequestCommand,
    },
    /// Manage direct mesh peers
    Peer {
        #[command(subcommand)]
        command: DirectPeerCommand,
    },
    /// Manage direct mesh firewall rules
    Firewall {
        #[command(subcommand)]
        command: FirewallCommand,
    },
    /// Manage direct mesh coordinator policy
    Policy {
        #[command(subcommand)]
        command: PolicyCommand,
    },
}

#[derive(Subcommand, Debug)]
pub enum DirectRequestCommand {
    /// List pending join requests
    #[command(alias = "list")]
    Ls(RequestsArgs),
    /// Accept a pending join request
    Accept(AcceptArgs),
    /// Deny a pending join request
    Deny(DenyArgs),
}

#[derive(Subcommand, Debug)]
pub enum DirectPeerCommand {
    /// Kick a peer from a direct network
    Kick(KickArgs),
    /// Manage direct peer-to-peer contact connections
    Connect(ConnectArgs),
}

#[derive(Args, Debug)]
pub struct CreateArgs {
    #[arg(long, env = "WARP_HOSTNAME")]
    pub hostname: Option<String>,
    #[arg(long)]
    pub open: bool,
    #[arg(long = "name")]
    pub network_name: Option<String>,
    #[arg(long)]
    pub secret: Option<String>,
    #[arg(long)]
    pub cidr: Option<String>,
    #[arg(long, env = "WARP_NO_ENCRYPT_STATE")]
    pub no_encrypt_state: bool,
}

#[derive(Args, Debug)]
pub struct JoinArgs {
    pub invite_code: String,
    #[arg(long, env = "WARP_HOSTNAME")]
    pub hostname: Option<String>,
    #[arg(long)]
    pub auto_accept_firewall: bool,
    #[arg(long, env = "WARP_NO_ENCRYPT_STATE")]
    pub no_encrypt_state: bool,
}

#[derive(Args, Debug)]
pub struct InviteArgs {
    pub network: Option<String>,
    #[arg(long)]
    pub reusable: bool,
    #[arg(long)]
    pub require_approval: bool,
    #[arg(long, default_value = "24h")]
    pub expires: String,
}

#[derive(Args, Debug)]
pub struct RequestsArgs {
    pub network: Option<String>,
}

#[derive(Args, Debug)]
pub struct AcceptArgs {
    pub peer_id: String,
    #[arg(long)]
    pub network: Option<String>,
}

#[derive(Args, Debug)]
pub struct DenyArgs {
    pub peer_id: String,
    #[arg(long)]
    pub network: Option<String>,
}

#[derive(Args, Debug)]
pub struct KickArgs {
    pub peer_id: String,
    #[arg(long)]
    pub network: Option<String>,
}

#[derive(Args, Debug)]
pub struct ConnectArgs {
    #[arg(required = false)]
    pub contact_id: Option<String>,
    #[command(subcommand)]
    pub cmd: Option<ConnectCommand>,
}

#[derive(Subcommand, Debug)]
pub enum ConnectCommand {
    Allow { contact_id: String },
    Pending,
    Accept { contact_id: String },
    Deny { contact_id: String },
    Rotate,
}

#[derive(Args, Debug)]
pub struct KeepAliveArgs {
    pub hostname: String,
    #[arg(long)]
    pub off: bool,
}

#[derive(Subcommand, Debug)]
pub enum PolicyCommand {
    Show,
    Set { file: String },
    Clear,
}

#[derive(Args, Debug)]
pub struct UpgradeArgs {
    #[arg(
        long,
        env = "CONTROL_PLANE_URL",
        default_value = "http://127.0.0.1:8080"
    )]
    pub control_url: String,
    /// Enrollment token (also accepts global --token or WARP_ENROLL_TOKEN)
    #[arg(long = "enroll-token", env = "WARP_ENROLL_TOKEN")]
    pub enroll_token: Option<String>,
}

#[derive(Args, Debug)]
pub struct LeaveArgs {
    #[arg(long)]
    pub network: Option<String>,
    pub name: Option<String>,
}

#[derive(Subcommand, Debug)]
pub enum FirewallCommand {
    Show,
    Off,
    Add(FirewallAddArgs),
    #[command(aliases = ["remove", "delete"])]
    Rm {
        index: usize,
    },
    Reset,
    FlushConntrack,
    Pending,
    Accept,
    RejectSuggestion,
}

#[derive(Args, Debug)]
pub struct FirewallAddArgs {
    #[arg(long)]
    pub network: Option<String>,
    pub direction: String,
    pub action: String,
    #[arg(short = 'p', long, default_value = "tcp")]
    pub protocol: String,
    #[arg(long)]
    pub port: Option<String>,
    #[arg(long)]
    pub peer: Option<String>,
}

pub async fn run_direct(
    command: DirectCommand,
    state_dir: Option<&str>,
    global: &GlobalArgs,
) -> anyhow::Result<()> {
    match command {
        DirectCommand::Create(a) => run_create(a, state_dir, global).await,
        DirectCommand::Join(a) => run_join(a, state_dir, global).await,
        DirectCommand::Leave(a) => run_leave(a, state_dir, global).await,
        DirectCommand::Upgrade(a) => run_upgrade(a, state_dir, global).await,
        DirectCommand::Invite(a) => run_invite(a, state_dir, global).await,
        DirectCommand::KeepAlive(a) => run_keep_alive(a, state_dir, global).await,
        DirectCommand::Request { command } => match command {
            DirectRequestCommand::Ls(a) => run_requests(a, state_dir, global).await,
            DirectRequestCommand::Accept(a) => run_accept(a, state_dir, global).await,
            DirectRequestCommand::Deny(a) => run_deny(a, state_dir, global).await,
        },
        DirectCommand::Peer { command } => match command {
            DirectPeerCommand::Kick(a) => run_kick(a, state_dir, global).await,
            DirectPeerCommand::Connect(a) => run_connect(a, state_dir, global).await,
        },
        DirectCommand::Firewall { command } => run_firewall(command, state_dir, global).await,
        DirectCommand::Policy { command } => run_policy(command, state_dir, global).await,
    }
}

pub async fn run_create(
    args: CreateArgs,
    state_dir: Option<&str>,
    global: &GlobalArgs,
) -> anyhow::Result<()> {
    let client =
        crate::client::cli::cmds::ensure_daemon_running(state_dir, "create a network").await?;
    crate::client::service::ensure_admin()?;
    let body = NetworkCreateRequest {
        hostname: args.hostname,
        open: args.open,
        network_name: args.network_name.clone(),
        secret: args.secret,
        cidr: args.cidr,
        no_encrypt_state: args.no_encrypt_state,
    };
    let resp = client.network_create(&body).await?;
    crate::client::cli::cmds::wait_until_daemon(state_dir, 60).await?;
    emit_output(
        global,
        &json!({ "ok": true, "message": resp.message }),
        |fmt| {
            print_kv(&[("Status", resp.message.clone())], fmt);
        },
    )
}

pub async fn run_join(
    args: JoinArgs,
    state_dir: Option<&str>,
    global: &GlobalArgs,
) -> anyhow::Result<()> {
    let client =
        crate::client::cli::cmds::ensure_daemon_running(state_dir, "join a network").await?;
    crate::client::service::ensure_admin()?;
    let body = NetworkJoinRequest {
        invite_code: args.invite_code,
        hostname: args.hostname,
        auto_accept_firewall: args.auto_accept_firewall,
        no_encrypt_state: args.no_encrypt_state,
    };
    let resp = client.network_join(&body).await?;
    crate::client::cli::cmds::wait_until_daemon(state_dir, 60).await?;
    emit_output(
        global,
        &json!({ "ok": true, "message": resp.message }),
        |fmt| {
            print_kv(&[("Status", resp.message.clone())], fmt);
        },
    )
}

pub async fn run_invite(
    args: InviteArgs,
    state_dir: Option<&str>,
    global: &GlobalArgs,
) -> anyhow::Result<()> {
    let client = ipc_or_err(state_dir).await?;
    let body = DirectInviteRequest {
        network: args.network.clone(),
        reusable: args.reusable,
        require_approval: args.reusable || args.require_approval,
        expires: args.expires,
    };
    let resp = client.direct_invite(&body).await?;
    emit_output(global, &json!({ "code": resp.code }), |fmt| {
        print_kv(&[("Invite Code", resp.code.clone())], fmt);
    })
}

pub async fn run_requests(
    args: RequestsArgs,
    state_dir: Option<&str>,
    global: &GlobalArgs,
) -> anyhow::Result<()> {
    let client = ipc_or_err(state_dir).await?;
    let resp = client.direct_requests(args.network.as_deref()).await?;
    emit_output(global, &resp, |fmt| {
        if resp.requests.is_empty() {
            println!("No pending join requests.");
            return;
        }
        let mut t = Table::new(&["INDEX", "ENDPOINT", "HOSTNAME"]);
        for (i, p) in resp.requests.iter().enumerate() {
            t.row([&i.to_string(), p.endpoint_id.as_str(), p.hostname.as_str()]);
        }
        t.print(fmt);
    })
}

pub async fn run_accept(
    args: AcceptArgs,
    state_dir: Option<&str>,
    global: &GlobalArgs,
) -> anyhow::Result<()> {
    let client = ipc_or_err(state_dir).await?;
    let resp = client
        .direct_accept(&args.peer_id, args.network.as_deref())
        .await?;
    emit_output(
        global,
        &json!({ "ok": true, "message": resp.message }),
        |fmt| {
            print_kv(&[("Status", resp.message.clone())], fmt);
        },
    )
}

pub async fn run_deny(
    args: DenyArgs,
    state_dir: Option<&str>,
    global: &GlobalArgs,
) -> anyhow::Result<()> {
    let client = ipc_or_err(state_dir).await?;
    let resp = client
        .direct_deny(&args.peer_id, args.network.as_deref())
        .await?;
    emit_output(
        global,
        &json!({ "ok": true, "message": resp.message }),
        |fmt| {
            print_kv(&[("Status", resp.message.clone())], fmt);
        },
    )
}

pub async fn run_kick(
    args: KickArgs,
    state_dir: Option<&str>,
    global: &GlobalArgs,
) -> anyhow::Result<()> {
    let client = ipc_or_err(state_dir).await?;
    let resp = client
        .direct_kick(&args.peer_id, args.network.as_deref())
        .await?;
    emit_output(
        global,
        &json!({ "ok": true, "message": resp.message }),
        |fmt| {
            print_kv(&[("Status", resp.message.clone())], fmt);
        },
    )
}

pub async fn run_connect(
    args: ConnectArgs,
    state_dir: Option<&str>,
    global: &GlobalArgs,
) -> anyhow::Result<()> {
    let client = ipc_or_err(state_dir).await?;
    if let Some(cmd) = args.cmd {
        match cmd {
            ConnectCommand::Allow { contact_id } => {
                let resp = client.direct_connect_allow(contact_id).await?;
                emit_output(
                    global,
                    &json!({ "ok": true, "message": resp.message }),
                    |fmt| {
                        print_kv(&[("Status", resp.message.clone())], fmt);
                    },
                )
            }
            ConnectCommand::Pending => {
                let resp = client.direct_connect_pending().await?;
                emit_output(global, &resp, |fmt| {
                    if resp.requests.is_empty() {
                        println!("(no pending connect requests)");
                        return;
                    }
                    let mut t = Table::new(&["CONTACT", "HOSTNAME", "ENDPOINT", "RECEIVED"]);
                    for r in &resp.requests {
                        t.row([
                            r.contact_id.as_str(),
                            r.hostname.as_str(),
                            r.endpoint_id.as_str(),
                            r.received_at.as_str(),
                        ]);
                    }
                    t.print(fmt);
                })
            }
            ConnectCommand::Accept { contact_id } => {
                let resp = client.direct_connect_accept(&contact_id).await?;
                emit_output(
                    global,
                    &json!({ "ok": true, "message": resp.message }),
                    |fmt| {
                        print_kv(&[("Status", resp.message.clone())], fmt);
                    },
                )
            }
            ConnectCommand::Deny { contact_id } => {
                let resp = client.direct_connect_deny(&contact_id).await?;
                emit_output(
                    global,
                    &json!({ "ok": true, "message": resp.message }),
                    |fmt| {
                        print_kv(&[("Status", resp.message.clone())], fmt);
                    },
                )
            }
            ConnectCommand::Rotate => {
                let resp = client.direct_connect_rotate().await?;
                emit_output(global, &resp, |fmt| {
                    print_kv(&[("New contact id", resp.contact_id.clone())], fmt);
                })
            }
        }
    } else if let Some(contact_id) = args.contact_id {
        let resp = client.direct_connect(contact_id).await?;
        emit_output(
            global,
            &json!({ "ok": true, "message": resp.message }),
            |fmt| {
                print_kv(&[("Status", resp.message.clone())], fmt);
            },
        )
    } else {
        anyhow::bail!(
            "usage: warp mesh direct peer connect <contact_id> | allow|pending|accept|deny|rotate"
        );
    }
}

pub async fn run_firewall(
    cmd: FirewallCommand,
    state_dir: Option<&str>,
    global: &GlobalArgs,
) -> anyhow::Result<()> {
    let client = ipc_or_err(state_dir).await?;
    match cmd {
        FirewallCommand::Show => {
            let resp = client.direct_firewall_show(None).await?;
            emit_output(global, &resp, |fmt| {
                print_kv(
                    &[
                        ("Enabled", resp.enabled.to_string()),
                        ("Conntrack", resp.conntrack_entries.to_string()),
                        ("Allowed", resp.packets_allowed.to_string()),
                        ("Denied", resp.packets_denied.to_string()),
                        ("Rejected", resp.packets_rejected.to_string()),
                    ],
                    fmt,
                );
                if !resp.rules.is_empty() {
                    let mut t = Table::new(&["INDEX", "DIR", "ACTION", "PROTO", "PORTS", "PEER"]);
                    for r in &resp.rules {
                        t.row([
                            &r.index.to_string(),
                            r.direction.as_str(),
                            r.action.as_str(),
                            r.protocol.as_str(),
                            &format!("{:?}", r.ports),
                            r.peer.as_deref().unwrap_or("*"),
                        ]);
                    }
                    t.print(fmt);
                }
            })
        }
        FirewallCommand::Off => {
            let resp = client.direct_firewall_off(None).await?;
            emit_output(
                global,
                &json!({ "ok": true, "message": resp.message }),
                |fmt| {
                    print_kv(&[("Status", resp.message.clone())], fmt);
                },
            )
        }
        FirewallCommand::Add(a) => {
            let body = DirectFirewallAddRequest {
                network: a.network,
                direction: a.direction,
                action: a.action,
                protocol: a.protocol,
                port: a.port,
                peer: a.peer,
            };
            let resp = client.direct_firewall_add(&body).await?;
            emit_output(
                global,
                &json!({ "ok": true, "message": resp.message }),
                |fmt| {
                    print_kv(&[("Status", resp.message.clone())], fmt);
                },
            )
        }
        FirewallCommand::Rm { index } => {
            let resp = client.direct_firewall_remove(index, None).await?;
            emit_output(
                global,
                &json!({ "ok": true, "message": resp.message }),
                |fmt| {
                    print_kv(&[("Status", resp.message.clone())], fmt);
                },
            )
        }
        FirewallCommand::Reset => {
            let resp = client.direct_firewall_reset(None).await?;
            emit_output(
                global,
                &json!({ "ok": true, "message": resp.message }),
                |fmt| {
                    print_kv(&[("Status", resp.message.clone())], fmt);
                },
            )
        }
        FirewallCommand::FlushConntrack => {
            let resp = client.direct_firewall_flush_conntrack(None).await?;
            emit_output(
                global,
                &json!({ "ok": true, "message": resp.message }),
                |fmt| {
                    print_kv(&[("Status", resp.message.clone())], fmt);
                },
            )
        }
        FirewallCommand::Pending => {
            let resp = client.direct_firewall_pending(None).await?;
            emit_output(global, &resp, |fmt| {
                print_kv(
                    &[(
                        "Pending",
                        resp.pending
                            .clone()
                            .unwrap_or_else(|| "(no pending suggestion)".into()),
                    )],
                    fmt,
                );
            })
        }
        FirewallCommand::Accept => {
            let resp = client.direct_firewall_accept_suggestion(None).await?;
            emit_output(
                global,
                &json!({ "ok": true, "message": resp.message }),
                |fmt| {
                    print_kv(&[("Status", resp.message.clone())], fmt);
                },
            )
        }
        FirewallCommand::RejectSuggestion => {
            let resp = client.direct_firewall_reject_suggestion(None).await?;
            emit_output(
                global,
                &json!({ "ok": true, "message": resp.message }),
                |fmt| {
                    print_kv(&[("Status", resp.message.clone())], fmt);
                },
            )
        }
    }
}

pub async fn run_policy(
    cmd: PolicyCommand,
    state_dir: Option<&str>,
    global: &GlobalArgs,
) -> anyhow::Result<()> {
    let client = ipc_or_err(state_dir).await?;
    match cmd {
        PolicyCommand::Show => {
            let resp = client.direct_policy_show(None).await?;
            emit_output(global, &resp, |_| match &resp.json {
                Some(s) => println!("{s}"),
                None => println!("(no published policy)"),
            })
        }
        PolicyCommand::Set { file } => {
            let toml = std::fs::read_to_string(&file)
                .with_context(|| format!("read policy file {file}"))?;
            let body = DirectPolicySetRequest {
                network: None,
                toml,
            };
            let resp = client.direct_policy_set(&body).await?;
            emit_output(
                global,
                &json!({ "ok": true, "message": resp.message }),
                |fmt| {
                    print_kv(&[("Status", resp.message.clone())], fmt);
                },
            )
        }
        PolicyCommand::Clear => {
            let resp = client.direct_policy_clear(None).await?;
            emit_output(
                global,
                &json!({ "ok": true, "message": resp.message }),
                |fmt| {
                    print_kv(&[("Status", resp.message.clone())], fmt);
                },
            )
        }
    }
}

pub async fn run_keep_alive(
    args: KeepAliveArgs,
    state_dir: Option<&str>,
    global: &GlobalArgs,
) -> anyhow::Result<()> {
    let client = ipc_or_err(state_dir).await?;
    let body = DirectKeepAliveRequest {
        hostname: args.hostname,
        enable: !args.off,
    };
    let resp = client.direct_keep_alive(&body).await?;
    emit_output(
        global,
        &json!({ "ok": true, "message": resp.message }),
        |fmt| {
            print_kv(&[("Status", resp.message.clone())], fmt);
        },
    )
}

pub async fn run_upgrade(
    args: UpgradeArgs,
    state_dir: Option<&str>,
    global: &GlobalArgs,
) -> anyhow::Result<()> {
    crate::client::service::ensure_admin()?;
    let client = ipc_or_err(state_dir).await?;
    let body = NetworkUpgradeRequest {
        control_url: args.control_url,
        token: args.enroll_token.or_else(|| global.token.clone()),
    };
    let resp = client.network_upgrade(&body).await?;
    emit_output(
        global,
        &json!({ "ok": true, "message": resp.message }),
        |fmt| {
            print_kv(&[("Status", resp.message.clone())], fmt);
        },
    )
}

pub async fn run_leave(
    args: LeaveArgs,
    state_dir: Option<&str>,
    global: &GlobalArgs,
) -> anyhow::Result<()> {
    crate::client::service::ensure_admin()?;

    match ipc_or_err(state_dir).await {
        Ok(client) => {
            let body = NetworkLeaveRequest {
                network: args.network,
                name: args.name,
            };
            let resp = client.network_leave(&body).await?;
            emit_output(
                global,
                &json!({ "ok": true, "message": resp.message }),
                |fmt| {
                    print_kv(&[("Status", resp.message.clone())], fmt);
                },
            )
        }
        Err(_) => {
            let paths = crate::client::core::StatePaths::resolve(state_dir);
            let policy = crate::client::core::SealPolicy::from_env_and_flag(false);
            let name = args.network.or(args.name);
            let nname = crate::client::core::leave_direct_network(&paths, policy, name.as_deref())?;
            let _ = crate::client::service::reload_after_config(state_dir);
            emit_output(
                global,
                &json!({ "ok": true, "left_network": nname }),
                |fmt| {
                    print_kv(&[("Left Direct Network", nname.clone())], fmt);
                },
            )
        }
    }
}
