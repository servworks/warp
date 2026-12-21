use anyhow::{Result, bail};
use clap::Subcommand;
use oath::cli::{GlobalArgs, Table, emit_output, print_kv};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::client::cli::cmds_bootstrap;
use crate::client::cli::cmds_posture::{self, PostureCheckArgs};
use crate::client::cli::server_config::{WARP_APP, encode_uri_component};

#[derive(Subcommand, Debug)]
pub enum DeviceCommand {
    /// List devices across control plane
    #[command(alias = "list")]
    Ls {
        #[arg(long)]
        org: Option<String>,
    },
    /// Register a device via control plane
    Register {
        #[arg(long)]
        endpoint_id: String,
        #[arg(long)]
        org: String,
        #[arg(long)]
        network: Uuid,
        #[arg(long)]
        hostname: String,
        #[arg(long, default_value = "")]
        os: String,
        #[arg(long, default_value = "sdk")]
        device_type: String,
        #[arg(long)]
        expires_in: Option<String>,
    },
    /// Approve pending memberships for a device
    Approve { endpoint_id: String },
    /// Suspend all memberships for a device
    Suspend { endpoint_id: String },
    /// Delete a device by endpoint_id
    #[command(aliases = ["delete", "remove"])]
    Rm { endpoint_id: String },
    /// Enable or disable exit-node routing on a device
    #[command(name = "exit-node")]
    ExitNode {
        endpoint_id: String,
        #[arg(long, action = clap::ArgAction::Set)]
        enabled: bool,
    },
    /// Set peer file-send consent mode for a device
    #[command(name = "send-consent")]
    SendConsent {
        endpoint_id: String,
        #[arg(long)]
        mode: String,
        #[arg(long)]
        inbox_path: Option<String>,
        #[arg(long, default_value_t = false)]
        pin_blobs: bool,
    },
    /// Manage device key/value labels (local agent or remote --endpoint)
    Label {
        #[command(subcommand)]
        command: DeviceLabelCommand,
    },
    /// Manage device or organization tags
    Tag {
        #[command(subcommand)]
        command: DeviceTagCommand,
    },
    /// Set device inactivity expiry (local agent or remote --endpoint)
    Expiry {
        duration: String,
        #[arg(long)]
        endpoint: Option<String>,
    },
    /// Manage device posture checks, rules, and enforcement
    Posture {
        #[command(subcommand)]
        command: DevicePostureCommand,
    },
    /// Manage single-use device enrollment tokens
    #[command(name = "enroll-token")]
    EnrollToken {
        #[command(subcommand)]
        command: EnrollTokenCommand,
    },
}

#[derive(Subcommand, Debug)]
pub enum DeviceLabelCommand {
    /// Get labels on the local node or remote --endpoint
    #[command(alias = "ls")]
    Get {
        #[arg(long)]
        endpoint: Option<String>,
    },
    /// Set key=value labels on local node or remote --endpoint
    Set {
        pairs: Vec<String>,
        #[arg(long)]
        endpoint: Option<String>,
    },
    /// Remove a label key from local node or remote --endpoint
    #[command(aliases = ["delete", "remove"])]
    Rm {
        key: String,
        #[arg(long)]
        endpoint: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum DeviceTagCommand {
    /// List tags (local node, remote --endpoint, or org tag definitions with --org)
    #[command(alias = "list")]
    Ls {
        #[arg(long)]
        endpoint: Option<String>,
        #[arg(long)]
        org: Option<String>,
    },
    /// Add a tag to local node, remote --endpoint, or define org tag with --org
    #[command(aliases = ["create", "new"])]
    Add {
        tag: String,
        #[arg(long)]
        endpoint: Option<String>,
        #[arg(long)]
        org: Option<String>,
        #[arg(long, default_value = "")]
        description: String,
        #[arg(long, default_value_t = false)]
        auto_approve: bool,
    },
    /// Remove a tag from local node, remote --endpoint, or org tag definition by UUID (--org-tag)
    #[command(aliases = ["delete", "remove"])]
    Rm {
        tag: String,
        #[arg(long)]
        endpoint: Option<String>,
        #[arg(long, default_value_t = false)]
        org_tag: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum DevicePostureCommand {
    /// Local agent posture status
    Status,
    /// Local agent posture evaluation check
    Check(PostureCheckArgs),
    /// Trigger remote posture recheck on an endpoint
    Recheck { endpoint_id: String },
    /// Fetch remote collected posture attributes for an endpoint
    Attrs { endpoint_id: String },
    /// Manage posture definition rules
    Rule {
        #[command(subcommand)]
        command: PostureRuleCommand,
    },
    /// Set organization posture enforcement mode
    Enforcement {
        #[arg(long)]
        mode: String,
        #[arg(long)]
        org: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum PostureRuleCommand {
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
        expression: String,
        #[arg(long, default_value = "warn")]
        enforcement: String,
        #[arg(long, default_value = "")]
        remediation: String,
    },
    #[command(aliases = ["delete", "remove"])]
    Rm { id: Uuid },
}

#[derive(Subcommand, Debug)]
pub enum EnrollTokenCommand {
    #[command(alias = "list")]
    Ls {
        #[arg(long)]
        network: Option<Uuid>,
    },
    #[command(aliases = ["add", "new"])]
    Create {
        #[arg(long)]
        network: Uuid,
        #[arg(long, default_value_t = 60)]
        ttl_minutes: i64,
        #[arg(long = "tag")]
        tags: Vec<String>,
    },
    #[command(aliases = ["revoke", "delete", "remove"])]
    Rm { token_hash: String },
}

pub async fn run_device(
    global: &GlobalArgs,
    state_dir: Option<&str>,
    cmd: DeviceCommand,
) -> Result<()> {
    match cmd {
        DeviceCommand::Ls { org } => {
            let api = global.api_client(WARP_APP, "warp").await?;
            let path = match org {
                Some(o) => format!("/api/v1/admin/devices?org={}", encode_uri_component(&o)),
                None => "/api/v1/admin/devices".into(),
            };
            let val = api.get_json(&path).await?;
            emit_output(global, &val, |fmt| {
                let mut t = Table::new(&["ENDPOINT", "NAME", "IP", "CONNECTED", "STATUS"]);
                if let Some(arr) = val["devices"].as_array() {
                    for row in arr {
                        let ep = row["endpoint_id"].as_str().unwrap_or("-");
                        let short = &ep[..ep.len().min(12)];
                        t.row([
                            short,
                            row["name"].as_str().unwrap_or("-"),
                            row["assigned_ip"].as_str().unwrap_or("-"),
                            if row["agent_connected"].as_bool().unwrap_or(false) {
                                "online"
                            } else {
                                "offline"
                            },
                            row["membership_status"].as_str().unwrap_or("-"),
                        ]);
                    }
                }
                t.print(fmt);
            })
        }
        DeviceCommand::Register {
            endpoint_id,
            org,
            network,
            hostname,
            os,
            device_type,
            expires_in,
        } => {
            let api = global.api_client(WARP_APP, "warp").await?;
            let val = api
                .post_json(
                    "/api/v1/admin/devices/register",
                    &json!({
                        "endpoint_id": endpoint_id,
                        "organization_id": org,
                        "network_id": network,
                        "hostname": hostname,
                        "os": os,
                        "device_type": device_type,
                        "expires_in": expires_in,
                    }),
                )
                .await?;
            emit_output(global, &val, |fmt| {
                let assigned_ip = val["snapshot"]["memberships"][0]["assigned_ipv4"]
                    .as_str()
                    .or_else(|| val["snapshot"]["memberships"][0]["assigned_ip"].as_str())
                    .or_else(|| val["assigned_ip"].as_str())
                    .unwrap_or("-");
                print_kv(
                    &[
                        ("Endpoint", endpoint_id),
                        (
                            "Network",
                            val["network_name"].as_str().unwrap_or("-").to_owned(),
                        ),
                        ("Status", val["status"].as_str().unwrap_or("-").to_owned()),
                        ("IP", assigned_ip.to_owned()),
                    ],
                    fmt,
                );
            })
        }
        DeviceCommand::Approve { endpoint_id } => {
            let api = global.api_client(WARP_APP, "warp").await?;
            let val = api
                .post_json(
                    &format!(
                        "/api/v1/admin/devices/{}/approve",
                        encode_uri_component(&endpoint_id)
                    ),
                    &json!({}),
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(&[("Approved", endpoint_id)], fmt);
            })
        }
        DeviceCommand::Suspend { endpoint_id } => {
            let api = global.api_client(WARP_APP, "warp").await?;
            let val = api
                .post_json(
                    &format!(
                        "/api/v1/admin/devices/{}/suspend",
                        encode_uri_component(&endpoint_id)
                    ),
                    &json!({}),
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(&[("Suspended", endpoint_id)], fmt);
            })
        }
        DeviceCommand::Rm { endpoint_id } => {
            let api = global.api_client(WARP_APP, "warp").await?;
            let val = api
                .request_json::<Value>(
                    reqwest::Method::DELETE,
                    &format!(
                        "/api/v1/admin/devices/{}",
                        encode_uri_component(&endpoint_id)
                    ),
                    None,
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(&[("Deleted device", endpoint_id)], fmt);
            })
        }
        DeviceCommand::ExitNode {
            endpoint_id,
            enabled,
        } => {
            let api = global.api_client(WARP_APP, "warp").await?;
            let val = api
                .post_json(
                    &format!(
                        "/api/v1/admin/devices/{}/exit-node",
                        encode_uri_component(&endpoint_id)
                    ),
                    &json!({ "enabled": enabled }),
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("Endpoint", endpoint_id),
                        ("Exit Node", enabled.to_string()),
                    ],
                    fmt,
                );
            })
        }
        DeviceCommand::SendConsent {
            endpoint_id,
            mode,
            inbox_path,
            pin_blobs,
        } => {
            let api = global.api_client(WARP_APP, "warp").await?;
            let val = api
                .post_json(
                    &format!(
                        "/api/v1/admin/devices/{}/send-consent",
                        encode_uri_component(&endpoint_id)
                    ),
                    &json!({ "mode": mode, "inbox_path": inbox_path, "pin_blobs": pin_blobs }),
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(&[("Endpoint", endpoint_id), ("Consent Mode", mode)], fmt);
            })
        }
        DeviceCommand::Label { command } => match command {
            DeviceLabelCommand::Get { endpoint } => {
                if let Some(ep) = endpoint {
                    let api = global.api_client(WARP_APP, "warp").await?;
                    let val = api
                        .get_json(&format!(
                            "/api/v1/admin/devices/{}/labels",
                            encode_uri_component(&ep)
                        ))
                        .await?;
                    emit_output(global, &val, |fmt| {
                        let mut t = Table::new(&["KEY", "VALUE"]);
                        if let Some(obj) = val["labels"].as_object() {
                            for (k, v) in obj {
                                t.row([k.as_str(), v.as_str().unwrap_or("")]);
                            }
                        }
                        t.print(fmt);
                    })
                } else {
                    let client = crate::client::cli::cmds::ipc_or_err(state_dir).await?;
                    let info = client.device_info().await?;
                    let labels = info
                        .data
                        .get("labels")
                        .cloned()
                        .unwrap_or_else(|| json!({}));
                    emit_output(global, &json!({ "labels": labels }), |fmt| {
                        let mut t = Table::new(&["KEY", "VALUE"]);
                        if let Some(obj) = labels.as_object() {
                            for (k, v) in obj {
                                t.row([k.as_str(), v.as_str().unwrap_or("")]);
                            }
                        }
                        t.print(fmt);
                    })
                }
            }
            DeviceLabelCommand::Set { pairs, endpoint } => {
                if let Some(ep) = endpoint {
                    let api = global.api_client(WARP_APP, "warp").await?;
                    let mut results = Vec::new();
                    for p in &pairs {
                        let Some((k, v)) = p.split_once('=') else {
                            bail!("invalid label {p:?} (expected key=value)");
                        };
                        let res = api
                            .post_json(
                                &format!(
                                    "/api/v1/admin/devices/{}/labels",
                                    encode_uri_component(&ep)
                                ),
                                &json!({ "key": k, "value": v }),
                            )
                            .await?;
                        results.push(res);
                    }
                    emit_output(global, &json!({ "updated": results }), |fmt| {
                        print_kv(&[("Endpoint", ep), ("Labels set", pairs.join(", "))], fmt);
                    })
                } else {
                    cmds_bootstrap::device_labels_set(&pairs, state_dir, global).await
                }
            }
            DeviceLabelCommand::Rm { key, endpoint } => {
                if let Some(ep) = endpoint {
                    let api = global.api_client(WARP_APP, "warp").await?;
                    let val = api
                        .request_json::<Value>(
                            reqwest::Method::DELETE,
                            &format!(
                                "/api/v1/admin/devices/{}/labels/{}",
                                encode_uri_component(&ep),
                                encode_uri_component(&key)
                            ),
                            None,
                        )
                        .await?;
                    emit_output(global, &val, |fmt| {
                        print_kv(&[("Deleted label", key)], fmt);
                    })
                } else {
                    cmds_bootstrap::device_labels_delete(&key, state_dir, global).await
                }
            }
        },
        DeviceCommand::Tag { command } => match command {
            DeviceTagCommand::Ls { endpoint, org } => {
                if let Some(ep) = endpoint {
                    let api = global.api_client(WARP_APP, "warp").await?;
                    let val = api
                        .get_json(&format!(
                            "/api/v1/admin/devices/{}/tags",
                            encode_uri_component(&ep)
                        ))
                        .await?;
                    emit_output(global, &val, |fmt| {
                        let mut t = Table::new(&["TAG"]);
                        if let Some(arr) = val["tags"].as_array() {
                            for tag in arr {
                                t.row([tag.as_str().unwrap_or("-")]);
                            }
                        }
                        t.print(fmt);
                    })
                } else if let Some(o) = org {
                    let api = global.api_client(WARP_APP, "warp").await?;
                    let val = api
                        .get_json(&format!(
                            "/api/v1/admin/tags?org={}",
                            encode_uri_component(&o)
                        ))
                        .await?;
                    emit_output(global, &val, |fmt| {
                        let mut t = Table::new(&["ID", "ORG", "NAME", "AUTO_APPROVE"]);
                        if let Some(arr) = val["tags"].as_array() {
                            for row in arr {
                                t.row([
                                    row["id"].as_str().unwrap_or("-"),
                                    row["organization_id"].as_str().unwrap_or("-"),
                                    row["name"].as_str().unwrap_or("-"),
                                    &row["auto_approve"].to_string(),
                                ]);
                            }
                        }
                        t.print(fmt);
                    })
                } else {
                    let client = crate::client::cli::cmds::ipc_or_err(state_dir).await?;
                    let info = client.device_info().await?;
                    let tags = info.data.get("tags").cloned().unwrap_or_else(|| json!([]));
                    emit_output(global, &json!({ "tags": tags }), |fmt| {
                        let mut t = Table::new(&["TAG"]);
                        if let Some(arr) = tags.as_array() {
                            for tag in arr {
                                t.row([tag.as_str().unwrap_or("-")]);
                            }
                        }
                        t.print(fmt);
                    })
                }
            }
            DeviceTagCommand::Add {
                tag,
                endpoint,
                org,
                description,
                auto_approve,
            } => {
                if let Some(ep) = endpoint {
                    let api = global.api_client(WARP_APP, "warp").await?;
                    let val = api
                        .post_json(
                            &format!("/api/v1/admin/devices/{}/tags", encode_uri_component(&ep)),
                            &json!({ "tag": tag }),
                        )
                        .await?;
                    emit_output(global, &val, |fmt| {
                        print_kv(&[("Endpoint", ep), ("Added tag", tag)], fmt);
                    })
                } else if let Some(o) = org {
                    let api = global.api_client(WARP_APP, "warp").await?;
                    let val = api
                        .post_json(
                            "/api/v1/admin/tags",
                            &json!({
                                "org": o,
                                "name": tag,
                                "description": description,
                                "auto_approve": auto_approve,
                            }),
                        )
                        .await?;
                    emit_output(global, &val, |fmt| {
                        print_kv(
                            &[
                                ("ID", val["id"].as_str().unwrap_or("-").to_owned()),
                                ("Tag", val["name"].as_str().unwrap_or("-").to_owned()),
                            ],
                            fmt,
                        );
                    })
                } else {
                    cmds_bootstrap::device_tags_add(&tag, state_dir, global).await
                }
            }
            DeviceTagCommand::Rm {
                tag,
                endpoint,
                org_tag,
            } => {
                if org_tag {
                    let api = global.api_client(WARP_APP, "warp").await?;
                    let val = api
                        .request_json::<Value>(
                            reqwest::Method::DELETE,
                            &format!("/api/v1/admin/tags/{}", encode_uri_component(&tag)),
                            None,
                        )
                        .await?;
                    emit_output(global, &val, |fmt| {
                        print_kv(&[("Deleted tag definition", tag)], fmt);
                    })
                } else if let Some(ep) = endpoint {
                    let api = global.api_client(WARP_APP, "warp").await?;
                    let val = api
                        .request_json::<Value>(
                            reqwest::Method::DELETE,
                            &format!(
                                "/api/v1/admin/devices/{}/tags/{}",
                                encode_uri_component(&ep),
                                encode_uri_component(&tag)
                            ),
                            None,
                        )
                        .await?;
                    emit_output(global, &val, |fmt| {
                        print_kv(&[("Removed tag", tag)], fmt);
                    })
                } else {
                    cmds_bootstrap::device_tags_remove(&tag, state_dir, global).await
                }
            }
        },
        DeviceCommand::Expiry { duration, endpoint } => {
            if let Some(ep) = endpoint {
                let api = global.api_client(WARP_APP, "warp").await?;
                let val = api
                    .patch_json(
                        &format!("/api/v1/admin/devices/{}/expiry", encode_uri_component(&ep)),
                        &json!({ "duration": duration }),
                    )
                    .await?;
                emit_output(global, &val, |fmt| {
                    print_kv(&[("Endpoint", ep), ("Expiry", duration)], fmt);
                })
            } else {
                cmds_bootstrap::device_expiry(&duration, state_dir, global).await
            }
        }
        DeviceCommand::Posture { command } => match command {
            DevicePostureCommand::Status => cmds_posture::run_status(state_dir, global).await,
            DevicePostureCommand::Check(a) => cmds_posture::run_check(a, state_dir, global).await,
            DevicePostureCommand::Recheck { endpoint_id } => {
                let api = global.api_client(WARP_APP, "warp").await?;
                let val = api
                    .post_json(
                        "/api/v1/admin/posture/recheck",
                        &json!({ "endpoint_id": endpoint_id }),
                    )
                    .await?;
                emit_output(global, &val, |fmt| {
                    print_kv(&[("Recheck requested", endpoint_id)], fmt);
                })
            }
            DevicePostureCommand::Attrs { endpoint_id } => {
                let api = global.api_client(WARP_APP, "warp").await?;
                let val = api
                    .get_json(&format!(
                        "/api/v1/admin/posture/attributes?endpoint_id={}",
                        encode_uri_component(&endpoint_id)
                    ))
                    .await?;
                emit_output(global, &val, |fmt| {
                    let mut t = Table::new(&["ATTRIBUTE", "VALUE"]);
                    if let Some(obj) = val.as_object() {
                        for (k, v) in obj {
                            t.row([k.as_str(), &v.to_string()]);
                        }
                    }
                    t.print(fmt);
                })
            }
            DevicePostureCommand::Rule { command } => {
                let api = global.api_client(WARP_APP, "warp").await?;
                match command {
                    PostureRuleCommand::Ls { org } => {
                        let path = match org {
                            Some(o) => format!(
                                "/api/v1/admin/posture/rules?org={}",
                                encode_uri_component(&o)
                            ),
                            None => "/api/v1/admin/posture/rules".into(),
                        };
                        let val = api.get_json(&path).await?;
                        emit_output(global, &val, |fmt| {
                            let mut t = Table::new(&["ID", "ORG", "NAME", "ENFORCEMENT", "EXPR"]);
                            if let Some(arr) = val["posture_rules"].as_array() {
                                for row in arr {
                                    t.row([
                                        row["id"].as_str().unwrap_or("-"),
                                        row["organization_id"].as_str().unwrap_or("-"),
                                        row["name"].as_str().unwrap_or("-"),
                                        row["enforcement"].as_str().unwrap_or("-"),
                                        row["expression"].as_str().unwrap_or("-"),
                                    ]);
                                }
                            }
                            t.print(fmt);
                        })
                    }
                    PostureRuleCommand::Add {
                        org,
                        network,
                        name,
                        expression,
                        enforcement,
                        remediation,
                    } => {
                        let val = api
                            .post_json(
                                "/api/v1/admin/posture/rules",
                                &json!({
                                    "org": org,
                                    "network": network,
                                    "name": name,
                                    "expression": expression,
                                    "enforcement": enforcement,
                                    "remediation": remediation,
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
                    PostureRuleCommand::Rm { id } => {
                        let val = api
                            .request_json::<Value>(
                                reqwest::Method::DELETE,
                                &format!("/api/v1/admin/posture/rules/{id}"),
                                None,
                            )
                            .await?;
                        emit_output(global, &val, |fmt| {
                            print_kv(&[("Deleted posture rule", id.to_string())], fmt);
                        })
                    }
                }
            }
            DevicePostureCommand::Enforcement { mode, org } => {
                let api = global.api_client(WARP_APP, "warp").await?;
                let val = api
                    .post_json(
                        "/api/v1/admin/posture/enforcement",
                        &json!({ "mode": mode, "org": org }),
                    )
                    .await?;
                emit_output(global, &val, |fmt| {
                    print_kv(&[("Enforcement Mode", mode)], fmt);
                })
            }
        },
        DeviceCommand::EnrollToken { command } => {
            let api = global.api_client(WARP_APP, "warp").await?;
            match command {
                EnrollTokenCommand::Ls { network } => {
                    let path = match network {
                        Some(n) => format!("/api/v1/admin/enroll-tokens?network={n}"),
                        None => "/api/v1/admin/enroll-tokens".into(),
                    };
                    let val = api.get_json(&path).await?;
                    emit_output(global, &val, |fmt| {
                        let mut t = Table::new(&["HASH_PREFIX", "NETWORK", "EXPIRES", "USED"]);
                        if let Some(arr) = val["enrollment_tokens"].as_array() {
                            for row in arr {
                                let h = row["token_hash"].as_str().unwrap_or("-");
                                t.row([
                                    &h[..h.len().min(12)],
                                    row["network_id"].as_str().unwrap_or("-"),
                                    row["expires_at"].as_str().unwrap_or("-"),
                                    row["used_at"].as_str().unwrap_or("unused"),
                                ]);
                            }
                        }
                        t.print(fmt);
                    })
                }
                EnrollTokenCommand::Create {
                    network,
                    ttl_minutes,
                    tags,
                } => {
                    let val = api
                        .post_json(
                            "/api/v1/admin/enroll-tokens",
                            &json!({
                                "network": network,
                                "ttl_minutes": ttl_minutes,
                                "tags": tags,
                            }),
                        )
                        .await?;
                    emit_output(global, &val, |fmt| {
                        print_kv(
                            &[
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
                EnrollTokenCommand::Rm { token_hash } => {
                    let val = api
                        .request_json::<Value>(
                            reqwest::Method::DELETE,
                            &format!(
                                "/api/v1/admin/enroll-tokens/{}",
                                encode_uri_component(&token_hash)
                            ),
                            None,
                        )
                        .await?;
                    emit_output(global, &val, |fmt| {
                        print_kv(&[("Revoked", val["revoked"].to_string())], fmt);
                    })
                }
            }
        }
    }
}
