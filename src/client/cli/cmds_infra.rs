use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::Subcommand;
use oath::cli::{GlobalArgs, Table, emit_output, print_kv};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::client::cli::cmds_policy::{
    self, PolicyApplyArgs, PolicyExportArgs, PolicyPathArgs, PolicyRollbackArgs, PolicySimulateArgs,
};
use crate::client::cli::server_config::{WARP_APP, encode_uri_component};

#[derive(Subcommand, Debug)]
pub enum InfraCommand {
    /// Manage public edge nodes
    Edge {
        #[command(subcommand)]
        command: InfraEdgeCommand,
    },
    /// Manage connectivity relays
    Relay {
        #[command(subcommand)]
        command: InfraRelayCommand,
    },
    /// Manage public tunnels and routing rules
    Tunnel {
        #[command(subcommand)]
        command: InfraTunnelCommand,
    },
    /// Manage subnet and internal hostname routes
    Route {
        #[command(subcommand)]
        command: InfraRouteCommand,
    },
    /// Manage private mesh serves
    Serve {
        #[command(subcommand)]
        command: InfraServeCommand,
    },
    /// Manage ACL policies, diff/drift, and revision history
    Policy {
        #[command(subcommand)]
        command: InfraPolicyCommand,
    },
    /// Manage SSH access policies
    #[command(name = "ssh-policy")]
    SshPolicy {
        #[command(subcommand)]
        command: InfraSshPolicyCommand,
    },
    /// Inspect or terminate SSH sessions and recordings
    #[command(name = "ssh-session")]
    SshSession {
        #[command(subcommand)]
        command: InfraSshSessionCommand,
    },
    /// Manage control-plane file transfers
    Transfer {
        #[command(subcommand)]
        command: InfraTransferCommand,
    },
    /// Query, ingest, and verify audit logs
    Audit {
        #[command(subcommand)]
        command: InfraAuditCommand,
    },
}

#[derive(Subcommand, Debug)]
pub enum InfraEdgeCommand {
    #[command(alias = "list")]
    Ls {
        #[arg(long)]
        org: Option<String>,
    },
    #[command(aliases = ["add", "new"])]
    Create {
        #[arg(long)]
        org: String,
        #[arg(long)]
        name: String,
        #[arg(long)]
        domain: String,
        #[arg(long, default_value = "unknown")]
        region: String,
        #[arg(long, default_value_t = 100)]
        capacity_limit: i32,
        #[arg(long, default_value_t = 60)]
        token_ttl_minutes: i64,
    },
    Token {
        edge_id: Uuid,
        #[arg(long, default_value_t = 60)]
        ttl_minutes: i64,
    },
    #[command(aliases = ["delete", "remove"])]
    Rm { id: Uuid },
}

#[derive(Subcommand, Debug)]
pub enum InfraRelayCommand {
    #[command(alias = "list")]
    Ls {
        #[arg(long)]
        org: Option<String>,
    },
    #[command(aliases = ["add", "new"])]
    Create {
        #[arg(long)]
        org: Option<String>,
        #[arg(long)]
        name: String,
        #[arg(long = "relay-url")]
        relay_url: String,
        #[arg(long, default_value = "unknown")]
        region: String,
        #[arg(long, default_value_t = 60)]
        token_ttl_minutes: i64,
    },
    Token {
        relay_id: Uuid,
        #[arg(long, default_value_t = 60)]
        ttl_minutes: i64,
    },
    #[command(aliases = ["delete", "remove"])]
    Rm { id: Uuid },
}

#[derive(Subcommand, Debug)]
pub enum InfraTunnelCommand {
    #[command(alias = "list")]
    Ls {
        #[arg(long)]
        org: Option<String>,
        #[arg(long)]
        active_only: bool,
    },
    #[command(aliases = ["add", "new"])]
    Create {
        #[arg(long)]
        endpoint: String,
        #[arg(long)]
        local_port: i32,
        #[arg(long, default_value = "https")]
        protocol: String,
        #[arg(long)]
        subdomain: String,
        #[arg(long)]
        edge: Option<Uuid>,
        #[arg(long)]
        basic_auth_user: Option<String>,
        #[arg(long, default_value = "warp.local")]
        domain: String,
    },
    #[command(aliases = ["delete", "remove"])]
    Rm { id: Uuid },
    Open {
        #[arg(long)]
        endpoint_id: String,
        #[arg(long)]
        tunnel_id: String,
        #[arg(long)]
        edge_addr: String,
        #[arg(long)]
        subdomain: String,
        #[arg(long)]
        public_hostname: String,
        #[arg(long)]
        local_port: u16,
        #[arg(long, default_value = "https")]
        protocol: String,
        #[arg(long)]
        auth_token: String,
        #[arg(long)]
        target_addr: Option<String>,
    },
    Stop {
        #[arg(long)]
        endpoint_id: String,
        #[arg(long)]
        tunnel_id: String,
    },
    Rule {
        #[command(subcommand)]
        command: InfraTunnelRuleCommand,
    },
}

#[derive(Subcommand, Debug)]
pub enum InfraTunnelRuleCommand {
    #[command(alias = "list")]
    Ls {
        #[arg(long)]
        tunnel: Option<Uuid>,
    },
    #[command(aliases = ["create", "new"])]
    Add {
        #[arg(long)]
        tunnel: Uuid,
        #[arg(long)]
        kind: String,
        #[arg(long = "match")]
        match_pattern: String,
        #[arg(long)]
        target_port: i32,
        #[arg(long, default_value_t = false)]
        strip_prefix: bool,
    },
    #[command(aliases = ["delete", "remove"])]
    Rm { id: Uuid },
}

#[derive(Subcommand, Debug)]
pub enum InfraRouteCommand {
    Subnet {
        #[command(subcommand)]
        command: InfraSubnetRouteCommand,
    },
    Hostname {
        #[command(subcommand)]
        command: InfraHostnameRouteCommand,
    },
}

#[derive(Subcommand, Debug)]
pub enum InfraSubnetRouteCommand {
    #[command(alias = "list")]
    Ls {
        #[arg(long)]
        network: Option<Uuid>,
    },
    #[command(aliases = ["create", "new"])]
    Add {
        #[arg(long)]
        network: Uuid,
        #[arg(long)]
        endpoint: String,
        #[arg(long)]
        cidr: String,
        #[arg(long, default_value = "")]
        description: String,
    },
    #[command(aliases = ["delete", "remove"])]
    Rm { id: Uuid },
}

#[derive(Subcommand, Debug)]
pub enum InfraHostnameRouteCommand {
    #[command(alias = "list")]
    Ls {
        #[arg(long)]
        network: Option<Uuid>,
    },
    #[command(aliases = ["create", "new"])]
    Add {
        #[arg(long)]
        network: Uuid,
        #[arg(long)]
        endpoint: String,
        #[arg(long)]
        hostname: String,
        #[arg(long)]
        target_ip: String,
    },
    #[command(aliases = ["delete", "remove"])]
    Rm { id: Uuid },
}

#[derive(Subcommand, Debug)]
pub enum InfraServeCommand {
    #[command(alias = "list")]
    Ls {
        #[arg(long)]
        org: Option<String>,
    },
    #[command(aliases = ["add", "new"])]
    Create {
        #[arg(long)]
        endpoint: String,
        #[arg(long)]
        local_port: i32,
        #[arg(long, default_value = "https")]
        protocol: String,
        #[arg(long)]
        hostname: String,
        #[arg(long, default_value = "all_peers")]
        access_mode: String,
        #[arg(long = "allowed-tag")]
        allowed_tags: Vec<String>,
    },
    #[command(aliases = ["delete", "remove"])]
    Rm { id: Uuid },
    Start {
        #[arg(long)]
        endpoint_id: String,
        #[arg(long)]
        serve_id: String,
        #[arg(long)]
        port: u16,
        #[arg(long, default_value = "https")]
        protocol: String,
        #[arg(long)]
        internal_hostname: String,
        #[arg(long, default_value = "all_peers")]
        access_mode: String,
    },
    Stop {
        #[arg(long)]
        endpoint_id: String,
        #[arg(long)]
        serve_id: String,
    },
}

#[derive(Subcommand, Debug)]
pub enum InfraPolicyCommand {
    #[command(alias = "list")]
    Ls {
        #[arg(long)]
        org: Option<String>,
    },
    #[command(aliases = ["create", "new"])]
    Add {
        #[arg(long)]
        org: String,
        #[arg(long)]
        network: Option<Uuid>,
        #[arg(long)]
        name: String,
        #[arg(long)]
        action: String,
        #[arg(long)]
        src: String,
        #[arg(long)]
        dst: String,
        #[arg(long, default_value = "any")]
        protocol: String,
        #[arg(long, default_value = "*")]
        ports: String,
        #[arg(long, default_value_t = 100)]
        priority: i32,
    },
    #[command(aliases = ["delete", "remove"])]
    Rm {
        id: Uuid,
    },
    Diff {
        path: PathBuf,
        #[arg(long)]
        org: Option<String>,
    },
    Drift {
        path: PathBuf,
        #[arg(long)]
        org: Option<String>,
    },
    History {
        #[arg(long)]
        org: Option<String>,
    },
    Validate(PolicyPathArgs),
    Test(PolicyPathArgs),
    Simulate(PolicySimulateArgs),
    Fmt(PolicyPathArgs),
    Export(PolicyExportArgs),
    Apply(PolicyApplyArgs),
    Rollback(PolicyRollbackArgs),
}

#[derive(Subcommand, Debug)]
pub enum InfraSshPolicyCommand {
    #[command(alias = "list")]
    Ls {
        #[arg(long)]
        org: Option<String>,
    },
    #[command(aliases = ["create", "new"])]
    Add {
        #[arg(long)]
        org: String,
        #[arg(long)]
        network: Option<Uuid>,
        #[arg(long)]
        name: String,
        #[arg(long)]
        src: String,
        #[arg(long)]
        dst: String,
        #[arg(long = "user")]
        allowed_users: Vec<String>,
        #[arg(long, default_value_t = false)]
        record: bool,
        #[arg(long, default_value = "allow")]
        action: String,
    },
    #[command(aliases = ["delete", "remove"])]
    Rm { id: Uuid },
}

#[derive(Subcommand, Debug)]
pub enum InfraSshSessionCommand {
    #[command(alias = "list")]
    Ls {
        #[arg(long)]
        org: Option<String>,
    },
    Kill {
        id: Uuid,
        #[arg(long)]
        endpoint_id: Option<String>,
    },
    Recordings {
        #[arg(long)]
        org: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum InfraTransferCommand {
    #[command(alias = "list")]
    Ls {
        #[arg(long)]
        org: Option<String>,
    },
    Decide {
        id: Uuid,
        #[arg(long)]
        decision: String,
    },
    Send {
        #[arg(long)]
        endpoint_id: String,
        #[arg(long)]
        transfer_id: String,
        #[arg(long)]
        path: String,
        #[arg(long)]
        target: String,
        #[arg(long)]
        message: Option<String>,
    },
    Accept {
        #[arg(long)]
        endpoint_id: String,
        #[arg(long)]
        transfer_id: String,
    },
    Reject {
        #[arg(long)]
        endpoint_id: String,
        #[arg(long)]
        transfer_id: String,
        #[arg(long)]
        reason: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum InfraAuditCommand {
    #[command(alias = "list")]
    Ls,
    Ingest {
        /// Path to JSON file containing `{ "events": [...] }`
        file: PathBuf,
    },
    Verify {
        #[arg(long)]
        org: String,
    },
}

fn opt_org(base: &str, org: Option<&str>) -> String {
    match org {
        Some(o) => format!("{base}?org={}", encode_uri_component(o)),
        None => base.to_owned(),
    }
}

pub async fn run_infra(
    global: &GlobalArgs,
    state_dir: Option<&str>,
    cmd: InfraCommand,
) -> Result<()> {
    match cmd {
        InfraCommand::Policy {
            command: InfraPolicyCommand::Validate(a),
        } => return cmds_policy::run_validate(a, state_dir, global).await,
        InfraCommand::Policy {
            command: InfraPolicyCommand::Test(a),
        } => return cmds_policy::run_test(a, state_dir, global).await,
        InfraCommand::Policy {
            command: InfraPolicyCommand::Simulate(a),
        } => return cmds_policy::run_simulate(a, state_dir, global).await,
        InfraCommand::Policy {
            command: InfraPolicyCommand::Fmt(a),
        } => return cmds_policy::run_fmt(a, state_dir, global).await,
        InfraCommand::Policy {
            command: InfraPolicyCommand::Export(a),
        } => return cmds_policy::run_export(a, state_dir, global).await,
        InfraCommand::Policy {
            command: InfraPolicyCommand::Apply(a),
        } => return cmds_policy::run_apply(a, state_dir, global).await,
        InfraCommand::Policy {
            command: InfraPolicyCommand::Rollback(a),
        } => return cmds_policy::run_rollback(a, state_dir, global).await,
        _ => {}
    }

    let api = global.api_client(WARP_APP, "warp").await?;
    match cmd {
        InfraCommand::Edge { command } => match command {
            InfraEdgeCommand::Ls { org } => {
                let val = api
                    .get_json(&opt_org("/api/v1/admin/edges", org.as_deref()))
                    .await?;
                emit_output(global, &val, |fmt| {
                    let mut t = Table::new(&["ID", "NAME", "DOMAIN", "STATUS", "TUNNELS"]);
                    if let Some(arr) = val["edges"].as_array() {
                        for r in arr {
                            t.row([
                                r["id"].as_str().unwrap_or("-"),
                                r["name"].as_str().unwrap_or("-"),
                                r["domain"].as_str().unwrap_or("-"),
                                r["status"].as_str().unwrap_or("-"),
                                &format!("{}/{}", r["active_tunnels"], r["capacity_limit"]),
                            ]);
                        }
                    }
                    t.print(fmt);
                })
            }
            InfraEdgeCommand::Create {
                org,
                name,
                domain,
                region,
                capacity_limit,
                token_ttl_minutes,
            } => {
                let val = api
                    .post_json(
                        "/api/v1/admin/edges",
                        &json!({
                            "org": org,
                            "name": name,
                            "domain": domain,
                            "region": region,
                            "capacity_limit": capacity_limit,
                            "token_ttl_minutes": token_ttl_minutes,
                        }),
                    )
                    .await?;
                emit_output(global, &val, |fmt| {
                    print_kv(
                        &[
                            ("ID", val["edge"]["id"].as_str().unwrap_or("-").to_owned()),
                            (
                                "Registration Token",
                                val["registration_token"].as_str().unwrap_or("-").to_owned(),
                            ),
                            (
                                "Expires",
                                val["expires_at"].as_str().unwrap_or("-").to_owned(),
                            ),
                        ],
                        fmt,
                    );
                })
            }
            InfraEdgeCommand::Token {
                edge_id,
                ttl_minutes,
            } => {
                let val = api
                    .post_json(
                        &format!("/api/v1/admin/edges/{edge_id}/token"),
                        &json!({ "ttl_minutes": ttl_minutes }),
                    )
                    .await?;
                emit_output(global, &val, |fmt| {
                    print_kv(
                        &[
                            ("Edge ID", edge_id.to_string()),
                            ("Token", val["token"].as_str().unwrap_or("-").to_owned()),
                            (
                                "Expires",
                                val["expires_at"].as_str().unwrap_or("-").to_owned(),
                            ),
                        ],
                        fmt,
                    );
                })
            }
            InfraEdgeCommand::Rm { id } => {
                let val = api
                    .request_json::<Value>(
                        reqwest::Method::DELETE,
                        &format!("/api/v1/admin/edges/{id}"),
                        None,
                    )
                    .await?;
                emit_output(global, &val, |fmt| {
                    print_kv(&[("Deleted edge", id.to_string())], fmt);
                })
            }
        },
        InfraCommand::Relay { command } => match command {
            InfraRelayCommand::Ls { org } => {
                let val = api
                    .get_json(&opt_org("/api/v1/admin/relays", org.as_deref()))
                    .await?;
                emit_output(global, &val, |fmt| {
                    let mut t = Table::new(&["ID", "NAME", "URL", "REGION", "STATUS"]);
                    if let Some(arr) = val["relays"].as_array() {
                        for r in arr {
                            t.row([
                                r["id"].as_str().unwrap_or("-"),
                                r["name"].as_str().unwrap_or("-"),
                                r["url"].as_str().unwrap_or("-"),
                                r["region"].as_str().unwrap_or("-"),
                                r["status"].as_str().unwrap_or("-"),
                            ]);
                        }
                    }
                    t.print(fmt);
                })
            }
            InfraRelayCommand::Create {
                org,
                name,
                relay_url,
                region,
                token_ttl_minutes,
            } => {
                let val = api
                    .post_json(
                        "/api/v1/admin/relays",
                        &json!({
                            "org": org,
                            "name": name,
                            "url": relay_url,
                            "region": region,
                            "token_ttl_minutes": token_ttl_minutes,
                        }),
                    )
                    .await?;
                emit_output(global, &val, |fmt| {
                    print_kv(
                        &[
                            ("ID", val["relay"]["id"].as_str().unwrap_or("-").to_owned()),
                            (
                                "Registration Token",
                                val["registration_token"].as_str().unwrap_or("-").to_owned(),
                            ),
                            (
                                "Expires",
                                val["expires_at"].as_str().unwrap_or("-").to_owned(),
                            ),
                        ],
                        fmt,
                    );
                })
            }
            InfraRelayCommand::Token {
                relay_id,
                ttl_minutes,
            } => {
                let val = api
                    .post_json(
                        &format!("/api/v1/admin/relays/{relay_id}/token"),
                        &json!({ "ttl_minutes": ttl_minutes }),
                    )
                    .await?;
                emit_output(global, &val, |fmt| {
                    print_kv(
                        &[
                            ("Relay ID", relay_id.to_string()),
                            ("Token", val["token"].as_str().unwrap_or("-").to_owned()),
                            (
                                "Expires",
                                val["expires_at"].as_str().unwrap_or("-").to_owned(),
                            ),
                        ],
                        fmt,
                    );
                })
            }
            InfraRelayCommand::Rm { id } => {
                let val = api
                    .request_json::<Value>(
                        reqwest::Method::DELETE,
                        &format!("/api/v1/admin/relays/{id}"),
                        None,
                    )
                    .await?;
                emit_output(global, &val, |fmt| {
                    print_kv(&[("Deleted relay", id.to_string())], fmt);
                })
            }
        },
        InfraCommand::Tunnel { command } => match command {
            InfraTunnelCommand::Ls { org, active_only } => {
                let mut path = opt_org("/api/v1/admin/tunnels", org.as_deref());
                if active_only {
                    path.push_str(if path.contains('?') {
                        "&active_only=true"
                    } else {
                        "?active_only=true"
                    });
                }
                let val = api.get_json(&path).await?;
                emit_output(global, &val, |fmt| {
                    let mut t = Table::new(&["ID", "HOSTNAME", "PORT", "PROTO", "STATUS"]);
                    if let Some(arr) = val["tunnels"].as_array() {
                        for r in arr {
                            t.row([
                                r["id"].as_str().unwrap_or("-"),
                                r["public_hostname"].as_str().unwrap_or("-"),
                                &r["local_port"].to_string(),
                                r["protocol"].as_str().unwrap_or("-"),
                                r["status"].as_str().unwrap_or("-"),
                            ]);
                        }
                    }
                    t.print(fmt);
                })
            }
            InfraTunnelCommand::Create {
                endpoint,
                local_port,
                protocol,
                subdomain,
                edge,
                basic_auth_user,
                domain,
            } => {
                let val = api
                    .post_json(
                        "/api/v1/admin/tunnels",
                        &json!({
                            "endpoint": endpoint,
                            "local_port": local_port,
                            "protocol": protocol,
                            "subdomain": subdomain,
                            "edge": edge,
                            "basic_auth_user": basic_auth_user,
                            "domain": domain,
                        }),
                    )
                    .await?;
                emit_output(global, &val, |fmt| {
                    print_kv(
                        &[
                            ("ID", val["id"].as_str().unwrap_or("-").to_owned()),
                            (
                                "Hostname",
                                val["public_hostname"].as_str().unwrap_or("-").to_owned(),
                            ),
                        ],
                        fmt,
                    );
                })
            }
            InfraTunnelCommand::Rm { id } => {
                let val = api
                    .request_json::<Value>(
                        reqwest::Method::DELETE,
                        &format!("/api/v1/admin/tunnels/{id}"),
                        None,
                    )
                    .await?;
                emit_output(global, &val, |fmt| {
                    print_kv(&[("Deleted tunnel", id.to_string())], fmt);
                })
            }
            InfraTunnelCommand::Open {
                endpoint_id,
                tunnel_id,
                edge_addr,
                subdomain,
                public_hostname,
                local_port,
                protocol,
                auth_token,
                target_addr,
            } => {
                let val = api
                    .post_json(
                        "/api/v1/admin/tunnels/open",
                        &json!({
                            "endpoint_id": endpoint_id,
                            "tunnel_id": tunnel_id,
                            "edge_addr": edge_addr,
                            "subdomain": subdomain,
                            "public_hostname": public_hostname,
                            "local_port": local_port,
                            "protocol": protocol,
                            "auth_token": auth_token,
                            "target_addr": target_addr,
                        }),
                    )
                    .await?;
                emit_output(global, &val, |fmt| {
                    print_kv(&[("Delivered", val["delivered"].to_string())], fmt);
                })
            }
            InfraTunnelCommand::Stop {
                endpoint_id,
                tunnel_id,
            } => {
                let val = api
                    .post_json(
                        "/api/v1/admin/tunnels/stop",
                        &json!({ "endpoint_id": endpoint_id, "tunnel_id": tunnel_id }),
                    )
                    .await?;
                emit_output(global, &val, |fmt| {
                    print_kv(&[("Delivered", val["delivered"].to_string())], fmt);
                })
            }
            InfraTunnelCommand::Rule { command } => match command {
                InfraTunnelRuleCommand::Ls { tunnel } => {
                    let path = match tunnel {
                        Some(t) => format!("/api/v1/admin/tunnels/rules?tunnel={t}"),
                        None => "/api/v1/admin/tunnels/rules".into(),
                    };
                    let val = api.get_json(&path).await?;
                    emit_output(global, &val, |fmt| {
                        let mut t = Table::new(&["ID", "TUNNEL", "KIND", "MATCH", "TARGET_PORT"]);
                        if let Some(arr) = val["rules"].as_array() {
                            for r in arr {
                                t.row([
                                    r["id"].as_str().unwrap_or("-"),
                                    r["tunnel_id"].as_str().unwrap_or("-"),
                                    r["kind"].as_str().unwrap_or("-"),
                                    r["match_pattern"].as_str().unwrap_or("-"),
                                    &r["target_port"].to_string(),
                                ]);
                            }
                        }
                        t.print(fmt);
                    })
                }
                InfraTunnelRuleCommand::Add {
                    tunnel,
                    kind,
                    match_pattern,
                    target_port,
                    strip_prefix,
                } => {
                    let val = api
                        .post_json(
                            &format!("/api/v1/admin/tunnels/{tunnel}/rules"),
                            &json!({
                                "kind": kind,
                                "match_pattern": match_pattern,
                                "target_port": target_port,
                                "strip_prefix": strip_prefix,
                            }),
                        )
                        .await?;
                    emit_output(global, &val, |fmt| {
                        print_kv(
                            &[("Rule ID", val["id"].as_str().unwrap_or("-").to_owned())],
                            fmt,
                        );
                    })
                }
                InfraTunnelRuleCommand::Rm { id } => {
                    let val = api
                        .request_json::<Value>(
                            reqwest::Method::DELETE,
                            &format!("/api/v1/admin/tunnels/rules/{id}"),
                            None,
                        )
                        .await?;
                    emit_output(global, &val, |fmt| {
                        print_kv(&[("Deleted rule", id.to_string())], fmt);
                    })
                }
            },
        },
        InfraCommand::Route { command } => match command {
            InfraRouteCommand::Subnet { command } => match command {
                InfraSubnetRouteCommand::Ls { network } => {
                    let path = match network {
                        Some(n) => format!("/api/v1/admin/routes/subnets?network={n}"),
                        None => "/api/v1/admin/routes/subnets".into(),
                    };
                    let val = api.get_json(&path).await?;
                    emit_output(global, &val, |fmt| {
                        let mut t = Table::new(&["ID", "NETWORK", "ENDPOINT", "CIDR", "ENABLED"]);
                        if let Some(arr) = val["subnet_routes"].as_array() {
                            for r in arr {
                                t.row([
                                    r["id"].as_str().unwrap_or("-"),
                                    r["network_id"].as_str().unwrap_or("-"),
                                    r["endpoint_id"].as_str().unwrap_or("-"),
                                    r["cidr"].as_str().unwrap_or("-"),
                                    &r["enabled"].to_string(),
                                ]);
                            }
                        }
                        t.print(fmt);
                    })
                }
                InfraSubnetRouteCommand::Add {
                    network,
                    endpoint,
                    cidr,
                    description,
                } => {
                    let val = api
                        .post_json(
                            "/api/v1/admin/routes/subnets",
                            &json!({
                                "network": network,
                                "endpoint": endpoint,
                                "cidr": cidr,
                                "description": description,
                            }),
                        )
                        .await?;
                    emit_output(global, &val, |fmt| {
                        print_kv(
                            &[
                                ("ID", val["id"].as_str().unwrap_or("-").to_owned()),
                                ("CIDR", val["cidr"].as_str().unwrap_or("-").to_owned()),
                            ],
                            fmt,
                        );
                    })
                }
                InfraSubnetRouteCommand::Rm { id } => {
                    let val = api
                        .request_json::<Value>(
                            reqwest::Method::DELETE,
                            &format!("/api/v1/admin/routes/subnets/{id}"),
                            None,
                        )
                        .await?;
                    emit_output(global, &val, |fmt| {
                        print_kv(&[("Deleted subnet route", id.to_string())], fmt);
                    })
                }
            },
            InfraRouteCommand::Hostname { command } => match command {
                InfraHostnameRouteCommand::Ls { network } => {
                    let path = match network {
                        Some(n) => format!("/api/v1/admin/routes/hostnames?network={n}"),
                        None => "/api/v1/admin/routes/hostnames".into(),
                    };
                    let val = api.get_json(&path).await?;
                    emit_output(global, &val, |fmt| {
                        let mut t = Table::new(&["ID", "NETWORK", "HOSTNAME", "TARGET_IP"]);
                        if let Some(arr) = val["hostname_routes"].as_array() {
                            for r in arr {
                                t.row([
                                    r["id"].as_str().unwrap_or("-"),
                                    r["network_id"].as_str().unwrap_or("-"),
                                    r["hostname"].as_str().unwrap_or("-"),
                                    r["target_ip"].as_str().unwrap_or("-"),
                                ]);
                            }
                        }
                        t.print(fmt);
                    })
                }
                InfraHostnameRouteCommand::Add {
                    network,
                    endpoint,
                    hostname,
                    target_ip,
                } => {
                    let val = api
                        .post_json(
                            "/api/v1/admin/routes/hostnames",
                            &json!({
                                "network": network,
                                "endpoint": endpoint,
                                "hostname": hostname,
                                "target_ip": target_ip,
                            }),
                        )
                        .await?;
                    emit_output(global, &val, |fmt| {
                        print_kv(
                            &[
                                ("ID", val["id"].as_str().unwrap_or("-").to_owned()),
                                (
                                    "Hostname",
                                    val["hostname"].as_str().unwrap_or("-").to_owned(),
                                ),
                            ],
                            fmt,
                        );
                    })
                }
                InfraHostnameRouteCommand::Rm { id } => {
                    let val = api
                        .request_json::<Value>(
                            reqwest::Method::DELETE,
                            &format!("/api/v1/admin/routes/hostnames/{id}"),
                            None,
                        )
                        .await?;
                    emit_output(global, &val, |fmt| {
                        print_kv(&[("Deleted hostname route", id.to_string())], fmt);
                    })
                }
            },
        },
        InfraCommand::Serve { command } => match command {
            InfraServeCommand::Ls { org } => {
                let val = api
                    .get_json(&opt_org("/api/v1/admin/serves", org.as_deref()))
                    .await?;
                emit_output(global, &val, |fmt| {
                    let mut t =
                        Table::new(&["ID", "HOSTNAME", "PORT", "PROTO", "ACCESS", "STATUS"]);
                    if let Some(arr) = val["serves"].as_array() {
                        for r in arr {
                            t.row([
                                r["id"].as_str().unwrap_or("-"),
                                r["internal_hostname"].as_str().unwrap_or("-"),
                                &r["local_port"].to_string(),
                                r["protocol"].as_str().unwrap_or("-"),
                                r["access_mode"].as_str().unwrap_or("-"),
                                r["status"].as_str().unwrap_or("-"),
                            ]);
                        }
                    }
                    t.print(fmt);
                })
            }
            InfraServeCommand::Create {
                endpoint,
                local_port,
                protocol,
                hostname,
                access_mode,
                allowed_tags,
            } => {
                let val = api
                    .post_json(
                        "/api/v1/admin/serves",
                        &json!({
                            "endpoint": endpoint,
                            "local_port": local_port,
                            "protocol": protocol,
                            "hostname": hostname,
                            "access_mode": access_mode,
                            "allowed_tags": allowed_tags,
                        }),
                    )
                    .await?;
                emit_output(global, &val, |fmt| {
                    print_kv(
                        &[
                            ("ID", val["id"].as_str().unwrap_or("-").to_owned()),
                            (
                                "Hostname",
                                val["internal_hostname"].as_str().unwrap_or("-").to_owned(),
                            ),
                        ],
                        fmt,
                    );
                })
            }
            InfraServeCommand::Rm { id } => {
                let val = api
                    .request_json::<Value>(
                        reqwest::Method::DELETE,
                        &format!("/api/v1/admin/serves/{id}"),
                        None,
                    )
                    .await?;
                emit_output(global, &val, |fmt| {
                    print_kv(&[("Deleted serve", id.to_string())], fmt);
                })
            }
            InfraServeCommand::Start {
                endpoint_id,
                serve_id,
                port,
                protocol,
                internal_hostname,
                access_mode,
            } => {
                let val = api
                    .post_json(
                        "/api/v1/admin/serves/start",
                        &json!({
                            "endpoint_id": endpoint_id,
                            "serve_id": serve_id,
                            "port": port,
                            "protocol": protocol,
                            "internal_hostname": internal_hostname,
                            "access_mode": access_mode,
                        }),
                    )
                    .await?;
                emit_output(global, &val, |fmt| {
                    print_kv(&[("Delivered", val["delivered"].to_string())], fmt);
                })
            }
            InfraServeCommand::Stop {
                endpoint_id,
                serve_id,
            } => {
                let val = api
                    .post_json(
                        "/api/v1/admin/serves/stop",
                        &json!({ "endpoint_id": endpoint_id, "serve_id": serve_id }),
                    )
                    .await?;
                emit_output(global, &val, |fmt| {
                    print_kv(&[("Delivered", val["delivered"].to_string())], fmt);
                })
            }
        },
        InfraCommand::Policy { command } => match command {
            InfraPolicyCommand::Ls { org } => {
                let val = api
                    .get_json(&opt_org("/api/v1/admin/policies", org.as_deref()))
                    .await?;
                emit_output(global, &val, |fmt| {
                    let mut t =
                        Table::new(&["ID", "NAME", "ACTION", "SRC", "DST", "PROTO", "PORTS"]);
                    if let Some(arr) = val["policies"].as_array() {
                        for r in arr {
                            t.row([
                                r["id"].as_str().unwrap_or("-"),
                                r["name"].as_str().unwrap_or("-"),
                                r["action"].as_str().unwrap_or("-"),
                                r["src"].as_str().unwrap_or("-"),
                                r["dst"].as_str().unwrap_or("-"),
                                r["protocol"].as_str().unwrap_or("-"),
                                r["ports"].as_str().unwrap_or("-"),
                            ]);
                        }
                    }
                    t.print(fmt);
                })
            }
            InfraPolicyCommand::Add {
                org,
                network,
                name,
                action,
                src,
                dst,
                protocol,
                ports,
                priority,
            } => {
                let val = api
                    .post_json(
                        "/api/v1/admin/policies",
                        &json!({
                            "org": org,
                            "network": network,
                            "name": name,
                            "action": action,
                            "src": src,
                            "dst": dst,
                            "protocol": protocol,
                            "ports": ports,
                            "priority": priority,
                        }),
                    )
                    .await?;
                emit_output(global, &val, |fmt| {
                    print_kv(
                        &[
                            ("ID", val["id"].as_str().unwrap_or("-").to_owned()),
                            ("Name", val["name"].as_str().unwrap_or("-").to_owned()),
                        ],
                        fmt,
                    );
                })
            }
            InfraPolicyCommand::Rm { id } => {
                let val = api
                    .request_json::<Value>(
                        reqwest::Method::DELETE,
                        &format!("/api/v1/admin/policies/{id}"),
                        None,
                    )
                    .await?;
                emit_output(global, &val, |fmt| {
                    print_kv(&[("Deleted policy", id.to_string())], fmt);
                })
            }
            InfraPolicyCommand::Diff { path, org } => {
                let (content, filename) = cmds_policy::read_policy_path(&path)?;
                let val = api
                    .post_json(
                        "/api/v1/admin/policies/diff",
                        &json!({ "org": org, "content": content, "filename": filename }),
                    )
                    .await?;
                emit_output(global, &val, |fmt| {
                    let mut t = Table::new(&["KIND", "ENTITY", "NAME", "SUMMARY"]);
                    if let Some(arr) = val["changes"].as_array() {
                        for c in arr {
                            t.row([
                                c["kind"].as_str().unwrap_or("-"),
                                c["entity"].as_str().unwrap_or("-"),
                                c["name"].as_str().unwrap_or("-"),
                                c["summary"].as_str().unwrap_or("-"),
                            ]);
                        }
                    }
                    t.print(fmt);
                })
            }
            InfraPolicyCommand::Drift { path, org } => {
                let (content, filename) = cmds_policy::read_policy_path(&path)?;
                let val = api
                    .post_json(
                        "/api/v1/admin/policies/drift",
                        &json!({ "org": org, "content": content, "filename": filename }),
                    )
                    .await?;
                emit_output(global, &val, |fmt| {
                    print_kv(
                        &[
                            ("Drifted", val["drifted"].to_string()),
                            (
                                "Live Hash",
                                val["live_hash"].as_str().unwrap_or("-").to_owned(),
                            ),
                            (
                                "Desired Hash",
                                val["desired_hash"].as_str().unwrap_or("-").to_owned(),
                            ),
                            (
                                "Changes",
                                val["changes"].as_array().map_or(0, Vec::len).to_string(),
                            ),
                        ],
                        fmt,
                    );
                })
            }
            InfraPolicyCommand::History { org } => {
                let val = api
                    .get_json(&opt_org("/api/v1/admin/policies/history", org.as_deref()))
                    .await?;
                emit_output(global, &val, |fmt| {
                    let mut t = Table::new(&["ID", "VERSION", "SOURCE", "HASH", "CREATED"]);
                    if let Some(arr) = val["revisions"].as_array() {
                        for r in arr {
                            t.row([
                                r["id"].as_str().unwrap_or("-"),
                                &r["version"].to_string(),
                                r["source"].as_str().unwrap_or("-"),
                                r["content_hash"].as_str().unwrap_or("-"),
                                r["created_at"].as_str().unwrap_or("-"),
                            ]);
                        }
                    }
                    t.print(fmt);
                })
            }
            _ => unreachable!(),
        },
        InfraCommand::SshPolicy { command } => match command {
            InfraSshPolicyCommand::Ls { org } => {
                let val = api
                    .get_json(&opt_org("/api/v1/admin/ssh-policies", org.as_deref()))
                    .await?;
                emit_output(global, &val, |fmt| {
                    let mut t = Table::new(&["ID", "NAME", "ACTION", "SRC", "DST", "RECORD"]);
                    if let Some(arr) = val["ssh_policies"].as_array() {
                        for r in arr {
                            t.row([
                                r["id"].as_str().unwrap_or("-"),
                                r["name"].as_str().unwrap_or("-"),
                                r["action"].as_str().unwrap_or("-"),
                                r["src"].as_str().unwrap_or("-"),
                                r["dst"].as_str().unwrap_or("-"),
                                &r["record_session"].to_string(),
                            ]);
                        }
                    }
                    t.print(fmt);
                })
            }
            InfraSshPolicyCommand::Add {
                org,
                network,
                name,
                src,
                dst,
                allowed_users,
                record,
                action,
            } => {
                let val = api
                    .post_json(
                        "/api/v1/admin/ssh-policies",
                        &json!({
                            "org": org,
                            "network": network,
                            "name": name,
                            "src": src,
                            "dst": dst,
                            "allowed_users": allowed_users,
                            "record": record,
                            "action": action,
                        }),
                    )
                    .await?;
                emit_output(global, &val, |fmt| {
                    print_kv(&[("ID", val["id"].as_str().unwrap_or("-").to_owned())], fmt);
                })
            }
            InfraSshPolicyCommand::Rm { id } => {
                let val = api
                    .request_json::<Value>(
                        reqwest::Method::DELETE,
                        &format!("/api/v1/admin/ssh-policies/{id}"),
                        None,
                    )
                    .await?;
                emit_output(global, &val, |fmt| {
                    print_kv(&[("Deleted SSH policy", id.to_string())], fmt);
                })
            }
        },
        InfraCommand::SshSession { command } => match command {
            InfraSshSessionCommand::Ls { org } => {
                let val = api
                    .get_json(&opt_org("/api/v1/admin/ssh-sessions", org.as_deref()))
                    .await?;
                emit_output(global, &val, |fmt| {
                    let mut t = Table::new(&["ID", "SRC", "DST", "USER", "STATUS", "STARTED"]);
                    if let Some(arr) = val["ssh_sessions"].as_array() {
                        for r in arr {
                            t.row([
                                r["id"].as_str().unwrap_or("-"),
                                r["source_endpoint_id"].as_str().unwrap_or("-"),
                                r["target_endpoint_id"].as_str().unwrap_or("-"),
                                r["target_user"].as_str().unwrap_or("-"),
                                r["status"].as_str().unwrap_or("-"),
                                r["started_at"].as_str().unwrap_or("-"),
                            ]);
                        }
                    }
                    t.print(fmt);
                })
            }
            InfraSshSessionCommand::Kill { id, endpoint_id } => {
                let val = api
                    .post_json(
                        &format!("/api/v1/admin/ssh-sessions/{id}/kill"),
                        &json!({ "endpoint_id": endpoint_id }),
                    )
                    .await?;
                emit_output(global, &val, |fmt| {
                    print_kv(
                        &[
                            ("Terminated", id.to_string()),
                            ("Delivered", val["delivered"].to_string()),
                        ],
                        fmt,
                    );
                })
            }
            InfraSshSessionCommand::Recordings { org } => {
                let val = api
                    .get_json(&opt_org("/api/v1/admin/ssh-recordings", org.as_deref()))
                    .await?;
                emit_output(global, &val, |fmt| {
                    let mut t = Table::new(&["ID", "SESSION", "RECORDER", "BYTES", "CREATED"]);
                    if let Some(arr) = val["ssh_recordings"].as_array() {
                        for r in arr {
                            t.row([
                                r["id"].as_str().unwrap_or("-"),
                                r["session_id"].as_str().unwrap_or("-"),
                                r["recorder_endpoint_id"].as_str().unwrap_or("-"),
                                &r["byte_size"].to_string(),
                                r["created_at"].as_str().unwrap_or("-"),
                            ]);
                        }
                    }
                    t.print(fmt);
                })
            }
        },
        InfraCommand::Transfer { command } => match command {
            InfraTransferCommand::Ls { org } => {
                let val = api
                    .get_json(&opt_org("/api/v1/admin/transfers", org.as_deref()))
                    .await?;
                emit_output(global, &val, |fmt| {
                    let mut t = Table::new(&["ID", "FILE", "SIZE", "STATUS", "CREATED"]);
                    if let Some(arr) = val["transfers"].as_array() {
                        for r in arr {
                            t.row([
                                r["id"].as_str().unwrap_or("-"),
                                r["filename"].as_str().unwrap_or("-"),
                                &r["size_bytes"].to_string(),
                                r["status"].as_str().unwrap_or("-"),
                                r["created_at"].as_str().unwrap_or("-"),
                            ]);
                        }
                    }
                    t.print(fmt);
                })
            }
            InfraTransferCommand::Decide { id, decision } => {
                let val = api
                    .post_json(
                        &format!("/api/v1/admin/transfers/{id}/decide"),
                        &json!({ "decision": decision }),
                    )
                    .await?;
                emit_output(global, &val, |fmt| {
                    print_kv(
                        &[
                            ("Transfer", id.to_string()),
                            ("Status", val["status"].as_str().unwrap_or("-").to_owned()),
                        ],
                        fmt,
                    );
                })
            }
            InfraTransferCommand::Send {
                endpoint_id,
                transfer_id,
                path,
                target,
                message,
            } => {
                let val = api
                    .post_json(
                        "/api/v1/admin/transfers/send",
                        &json!({
                            "endpoint_id": endpoint_id,
                            "transfer_id": transfer_id,
                            "path": path,
                            "target": target,
                            "message": message,
                        }),
                    )
                    .await?;
                emit_output(global, &val, |fmt| {
                    print_kv(&[("Delivered", val["delivered"].to_string())], fmt);
                })
            }
            InfraTransferCommand::Accept {
                endpoint_id,
                transfer_id,
            } => {
                let val = api
                    .post_json(
                        "/api/v1/admin/transfers/accept",
                        &json!({ "endpoint_id": endpoint_id, "transfer_id": transfer_id }),
                    )
                    .await?;
                emit_output(global, &val, |fmt| {
                    print_kv(&[("Delivered", val["delivered"].to_string())], fmt);
                })
            }
            InfraTransferCommand::Reject {
                endpoint_id,
                transfer_id,
                reason,
            } => {
                let val = api
                    .post_json(
                        "/api/v1/admin/transfers/reject",
                        &json!({
                            "endpoint_id": endpoint_id,
                            "transfer_id": transfer_id,
                            "reason": reason,
                        }),
                    )
                    .await?;
                emit_output(global, &val, |fmt| {
                    print_kv(&[("Delivered", val["delivered"].to_string())], fmt);
                })
            }
        },
        InfraCommand::Audit { command } => match command {
            InfraAuditCommand::Ls => {
                let val = api.get_json("/api/v1/admin/audit").await?;
                emit_output(global, &val, |fmt| {
                    let mut t = Table::new(&["SEQ", "TIME", "ACTOR", "ACTION", "OUTCOME"]);
                    if let Some(arr) = val["audit_logs"].as_array() {
                        for r in arr {
                            t.row([
                                &r["sequence"].to_string(),
                                r["time"].as_str().unwrap_or("-"),
                                r["actor"].as_str().unwrap_or("-"),
                                r["action"].as_str().unwrap_or("-"),
                                r["outcome"].as_str().unwrap_or("-"),
                            ]);
                        }
                    }
                    t.print(fmt);
                })
            }
            InfraAuditCommand::Ingest { file } => {
                let raw = std::fs::read_to_string(&file)
                    .with_context(|| format!("read audit ingest file {}", file.display()))?;
                let body: Value = serde_json::from_str(&raw).context("parse audit JSON")?;
                let val = api.post_json("/api/v1/admin/audit/ingest", &body).await?;
                emit_output(global, &val, |fmt| {
                    print_kv(&[("Accepted", val["accepted"].to_string())], fmt);
                })
            }
            InfraAuditCommand::Verify { org } => {
                let val = api
                    .post_json("/api/v1/admin/audit/verify", &json!({ "org": org }))
                    .await?;
                emit_output(global, &val, |fmt| {
                    print_kv(
                        &[
                            ("Org", val["org"].as_str().unwrap_or("-").to_owned()),
                            ("OK", val["ok"].to_string()),
                            ("Verified Events", val["events_verified"].to_string()),
                        ],
                        fmt,
                    );
                })
            }
        },
    }
}
