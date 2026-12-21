//! Bootstrap commands via the Local API (`warpd` must be running).

use std::collections::HashMap;

use crate::server::common::local_api::{
    DeviceExpiryRequest, DeviceLabelDeleteRequest, DeviceLabelRequest, DeviceTagAddRequest,
    DeviceTagRemoveRequest, LocalEnrollRequest,
};
use anyhow::{Context, bail};
use clap::Args;
use oath::cli::{GlobalArgs, emit_output, print_kv};
use serde_json::json;

use crate::client::api::WarpClient;
use crate::client::cli::cmds::ipc_or_err;

#[derive(Args, Debug)]
pub struct EnrollArgs {
    #[arg(
        long,
        env = "CONTROL_PLANE_URL",
        default_value = "http://127.0.0.1:8080"
    )]
    pub control_url: String,
    /// Enrollment token (also accepts global --token or WARP_ENROLL_TOKEN)
    #[arg(
        long = "enroll-token",
        env = "WARP_ENROLL_TOKEN",
        conflicts_with = "org"
    )]
    pub enroll_token: Option<String>,
    #[arg(long, env = "WARP_ORG_SLUG", conflicts_with = "enroll_token")]
    pub org: Option<String>,
    #[arg(long, env = "WARP_NETWORK")]
    pub network: Option<String>,
    #[arg(long, env = "WARP_HOSTNAME")]
    pub hostname: Option<String>,
    #[arg(long, default_value_t = 600)]
    pub wait_secs: u64,
    #[arg(long, env = "WARP_LABELS", conflicts_with = "labels_json")]
    pub labels: Option<String>,
    #[arg(long, env = "WARP_LABELS_JSON", conflicts_with = "labels")]
    pub labels_json: Option<String>,
    #[arg(long, env = "WARP_EXPIRES_IN")]
    pub expires_in: Option<String>,
    #[arg(long, env = "WARP_NO_ENCRYPT_STATE")]
    pub no_encrypt_state: bool,
    #[arg(long, env = "WARP_MANAGEMENT_URL")]
    pub management_url: Option<String>,
    #[arg(long, env = "WARP_DASHBOARD_URL")]
    pub dashboard_url: Option<String>,
}

#[derive(Args, Debug)]
pub struct ResetArgs {
    #[arg(long)]
    pub yes: bool,
}

pub async fn run_enroll(
    args: EnrollArgs,
    state_dir: Option<&str>,
    global: &GlobalArgs,
) -> anyhow::Result<()> {
    let client = crate::client::cli::cmds::ensure_daemon_running(state_dir, "enroll").await?;
    crate::client::service::ensure_admin()?;
    let labels = parse_labels(&args)?;
    let token = global.token.clone().or(args.enroll_token);
    if token.is_some() && args.org.is_some() {
        bail!("cannot specify both an enrollment token and --org");
    }
    let body = LocalEnrollRequest {
        control_url: args.control_url,
        token,
        org: args.org,
        network: args.network,
        hostname: args.hostname,
        wait_secs: args.wait_secs,
        labels,
        expires_in: args.expires_in,
        no_encrypt_state: args.no_encrypt_state,
        management_url: args.management_url,
        dashboard_url: args.dashboard_url,
    };
    let resp = client.enroll(&body).await?;
    wait_for_managed_network_ready(90).await?;
    emit_output(
        global,
        &json!({ "ok": true, "message": resp.message }),
        |fmt| {
            print_kv(&[("Status", resp.message.clone())], fmt);
        },
    )
}

async fn wait_for_managed_network_ready(secs: u64) -> anyhow::Result<()> {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(secs);
    let client = WarpClient::connect();
    let mut last_error = None;
    while tokio::time::Instant::now() < deadline {
        match client.node().await {
            Ok(node) if node.data_plane_up && !node.networks.is_empty() => return Ok(()),
            Ok(_) => {}
            Err(error) => last_error = Some(error),
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    Err(last_error
        .unwrap_or_else(|| anyhow::anyhow!("daemon did not make the enrolled network ready")))
    .context(format!(
        "enrolled state did not become network-ready within {secs}s"
    ))
}

pub async fn run_reset(
    args: ResetArgs,
    state_dir: Option<&str>,
    global: &GlobalArgs,
) -> anyhow::Result<()> {
    crate::client::service::ensure_admin()?;

    let targets: Vec<std::path::PathBuf> = if let Some(dir) = state_dir {
        vec![std::path::PathBuf::from(dir)]
    } else if let Ok(env_dir) = std::env::var("WARP_STATE_DIR") {
        let env_dir = std::path::PathBuf::from(env_dir);
        let system = crate::client::cli::state::StatePaths::system_dir();
        if env_dir == system {
            vec![system]
        } else {
            vec![system, env_dir]
        }
    } else {
        vec![crate::client::cli::state::StatePaths::system_dir()]
    };

    if !args.yes {
        let dirs: Vec<String> = targets.iter().map(|d| d.display().to_string()).collect();
        return emit_output(
            global,
            &json!({ "wiped": false, "confirm_required": true, "targets": dirs }),
            |_| {
                eprintln!("Re-run with --yes to wipe:");
                for dir in &targets {
                    eprintln!("  {}", dir.display());
                }
            },
        );
    }

    match crate::client::service::stop_for_reset() {
        Ok(()) => {}
        Err(e) => {
            if !global.is_json() {
                eprintln!("warning: could not stop service before reset: {e:#}");
            }
        }
    }
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;

    let mut wiped = Vec::new();
    for dir in &targets {
        if !dir.exists() {
            continue;
        }
        crate::client::service::wipe_state_dir(dir)
            .with_context(|| format!("wipe {}", dir.display()))?;
        wiped.push(dir.display().to_string());
    }

    if crate::client::service::probe().installed
        && let Err(e) = crate::client::service::start(state_dir)
        && !global.is_json()
    {
        eprintln!("warning: could not start service after reset: {e:#}");
    }
    emit_output(
        global,
        &json!({ "wiped": !wiped.is_empty(), "paths": wiped }),
        |fmt| {
            if wiped.is_empty() {
                print_kv(&[("Status", "nothing to wipe".into())], fmt);
            } else {
                print_kv(&[("Wiped", wiped.join(", "))], fmt);
            }
        },
    )
}

pub async fn device_labels_set(
    pairs: &[String],
    state_dir: Option<&str>,
    global: &GlobalArgs,
) -> anyhow::Result<()> {
    let client = ipc_or_err(state_dir).await?;
    let labels = parse_label_pairs(pairs)?;
    let resp = client
        .device_labels_set(&DeviceLabelRequest { labels })
        .await?;
    emit_output(
        global,
        &json!({ "ok": true, "message": resp.message }),
        |fmt| {
            print_kv(&[("Status", resp.message.clone())], fmt);
        },
    )
}

pub async fn device_labels_delete(
    key: &str,
    state_dir: Option<&str>,
    global: &GlobalArgs,
) -> anyhow::Result<()> {
    let client = ipc_or_err(state_dir).await?;
    let resp = client
        .device_labels_delete(&DeviceLabelDeleteRequest {
            key: key.to_string(),
        })
        .await?;
    emit_output(
        global,
        &json!({ "ok": true, "message": resp.message }),
        |fmt| {
            print_kv(&[("Status", resp.message.clone())], fmt);
        },
    )
}

pub async fn device_tags_add(
    tag: &str,
    state_dir: Option<&str>,
    global: &GlobalArgs,
) -> anyhow::Result<()> {
    let client = ipc_or_err(state_dir).await?;
    let resp = client
        .device_tags_add(&DeviceTagAddRequest {
            tag: tag.to_string(),
        })
        .await?;
    emit_output(
        global,
        &json!({ "ok": true, "message": resp.message }),
        |fmt| {
            print_kv(&[("Status", resp.message.clone())], fmt);
        },
    )
}

pub async fn device_tags_remove(
    tag: &str,
    state_dir: Option<&str>,
    global: &GlobalArgs,
) -> anyhow::Result<()> {
    let client = ipc_or_err(state_dir).await?;
    let resp = client
        .device_tags_remove(&DeviceTagRemoveRequest {
            tag: tag.to_string(),
        })
        .await?;
    emit_output(
        global,
        &json!({ "ok": true, "message": resp.message }),
        |fmt| {
            print_kv(&[("Status", resp.message.clone())], fmt);
        },
    )
}

pub async fn device_expiry(
    duration: &str,
    state_dir: Option<&str>,
    global: &GlobalArgs,
) -> anyhow::Result<()> {
    let client = ipc_or_err(state_dir).await?;
    let resp = client
        .device_expiry(&DeviceExpiryRequest {
            duration: duration.to_string(),
        })
        .await?;
    emit_output(
        global,
        &json!({ "ok": true, "message": resp.message }),
        |fmt| {
            print_kv(&[("Status", resp.message.clone())], fmt);
        },
    )
}

fn parse_labels(args: &EnrollArgs) -> anyhow::Result<Option<HashMap<String, String>>> {
    match (&args.labels, &args.labels_json) {
        (Some(csv), None) => Ok(Some(parse_label_csv(csv)?)),
        (None, Some(json)) => Ok(Some(parse_labels_json(json)?)),
        (None, None) => Ok(None),
        _ => unreachable!("clap conflicts_with"),
    }
}

fn parse_label_csv(csv: &str) -> anyhow::Result<HashMap<String, String>> {
    let mut out = HashMap::new();
    for part in csv.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let (k, v) = part
            .split_once('=')
            .with_context(|| format!("invalid label pair {part:?} (expected key=value)"))?;
        out.insert(k.trim().to_string(), v.trim().to_string());
    }
    Ok(out)
}

fn parse_labels_json(json: &str) -> anyhow::Result<HashMap<String, String>> {
    serde_json::from_str(json).context("parse labels JSON")
}

fn parse_label_pairs(pairs: &[String]) -> anyhow::Result<HashMap<String, String>> {
    let mut out = HashMap::new();
    for p in pairs {
        let (k, v) = p
            .split_once('=')
            .with_context(|| format!("invalid label {p:?} (expected key=value)"))?;
        out.insert(k.to_string(), v.to_string());
    }
    Ok(out)
}
