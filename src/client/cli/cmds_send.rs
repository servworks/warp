//! `warp mesh send` CLI - P2P file transfer over the mesh.

use crate::client::api::WarpClient;
use crate::server::common::local_api::{
    SendConfigInfo, SendFileRequest, SendSetConfigRequest, TransferInfo,
};
use clap::{Args, Subcommand};
use oath::cli::{GlobalArgs, Table, emit_output, print_kv};
use serde_json::json;

#[derive(Subcommand, Debug)]
pub enum SendCommand {
    /// Send a file or directory to a peer
    File(SendFileArgs),
    /// Accept a pending inbound offer
    Accept(TransferIdArgs),
    /// Reject a pending inbound offer
    Reject(RejectArgs),
    /// List active / pending transfers
    #[command(alias = "list")]
    Ls(ListArgs),
    /// Completed / failed / rejected history
    History(ListArgs),
    /// Show or update consent mode and inbox path
    Config(ConfigArgs),
}

#[derive(Args, Debug)]
pub struct SendFileArgs {
    /// Path to send
    pub path: String,
    /// Target hostname, mesh IP, endpoint id, or `tag:name`
    pub target: String,
    #[arg(short, long)]
    pub message: Option<String>,
    #[arg(long, env = "WARP_STATE_DIR")]
    pub state_dir: Option<String>,
}

#[derive(Args, Debug)]
pub struct TransferIdArgs {
    pub transfer_id: String,
    #[arg(long, env = "WARP_STATE_DIR")]
    pub state_dir: Option<String>,
}

#[derive(Args, Debug)]
pub struct RejectArgs {
    pub transfer_id: String,
    #[arg(long)]
    pub reason: Option<String>,
    #[arg(long, env = "WARP_STATE_DIR")]
    pub state_dir: Option<String>,
}

#[derive(Args, Debug)]
pub struct ListArgs {
    #[arg(long, env = "WARP_STATE_DIR")]
    pub state_dir: Option<String>,
}

#[derive(Args, Debug)]
pub struct ConfigArgs {
    /// Consent mode: auto_accept | prompt | deny
    #[arg(long)]
    pub consent: Option<String>,
    #[arg(long)]
    pub inbox: Option<String>,
    #[arg(long)]
    pub pin_blobs: Option<bool>,
    #[arg(long, env = "WARP_STATE_DIR")]
    pub state_dir: Option<String>,
}

pub async fn run(
    command: SendCommand,
    state_dir: Option<&str>,
    global: &GlobalArgs,
) -> anyhow::Result<()> {
    match command {
        SendCommand::File(a) => {
            let client = api_client(a.state_dir.as_deref().or(state_dir)).await?;
            let body = SendFileRequest {
                path: a.path,
                target: a.target,
                message: a.message,
            };
            let resp = client.transfers_send(&body).await?;
            print_transfers(global, &resp.transfers)?;
        }
        SendCommand::Accept(a) => {
            let client = api_client(a.state_dir.as_deref().or(state_dir)).await?;
            let transfer = client.transfers_accept(&a.transfer_id).await?;
            print_transfer(global, &transfer)?;
        }
        SendCommand::Reject(a) => {
            let client = api_client(a.state_dir.as_deref().or(state_dir)).await?;
            let resp = client.transfers_reject(&a.transfer_id, a.reason).await?;
            let out = json!({
                "transfer_id": a.transfer_id,
                "rejected": true,
                "message": resp.message,
            });
            emit_output(global, &out, |fmt| {
                print_kv(&[("Status", resp.message.clone())], fmt);
            })?;
        }
        SendCommand::Ls(a) => {
            let client = api_client(a.state_dir.as_deref().or(state_dir)).await?;
            let resp = client.transfers_list().await?;
            print_transfers(global, &resp.transfers)?;
        }
        SendCommand::History(a) => {
            let client = api_client(a.state_dir.as_deref().or(state_dir)).await?;
            let resp = client.transfers_history().await?;
            print_transfers(global, &resp.transfers)?;
        }
        SendCommand::Config(a) => {
            let client = api_client(a.state_dir.as_deref().or(state_dir)).await?;
            let config = if a.consent.is_some() || a.inbox.is_some() || a.pin_blobs.is_some() {
                let body = SendSetConfigRequest {
                    consent: a.consent,
                    inbox_path: a.inbox,
                    pin_blobs: a.pin_blobs,
                };
                client.send_set_config(&body).await?
            } else {
                client.send_config().await?
            };
            print_send_config(global, &config)?;
        }
    }
    Ok(())
}

async fn api_client(state_dir: Option<&str>) -> anyhow::Result<WarpClient> {
    crate::client::cli::cmds::ipc_or_err(state_dir).await
}

fn print_transfers(global: &GlobalArgs, transfers: &[TransferInfo]) -> anyhow::Result<()> {
    emit_output(global, &transfers, |fmt| {
        if transfers.is_empty() {
            println!("(none)");
            return;
        }
        let mut t = Table::new(&["ID", "DIR", "STATUS", "FILE", "PROGRESS", "PEER", "SIZE"]);
        for item in transfers {
            let peer = item
                .peer_hostname
                .as_deref()
                .unwrap_or(&item.peer_endpoint_id);
            t.row([
                &item.transfer_id[..8.min(item.transfer_id.len())],
                item.direction.as_str(),
                item.status.as_str(),
                item.file_name.as_str(),
                &format!("{:.0}%", item.percent),
                peer,
                &human_size(item.size),
            ]);
        }
        t.print(fmt);
    })
}

fn print_transfer(global: &GlobalArgs, tr: &TransferInfo) -> anyhow::Result<()> {
    emit_output(global, tr, |fmt| {
        print_kv(
            &[
                ("ID", tr.transfer_id.clone()),
                ("Status", tr.status.clone()),
                ("File", tr.file_name.clone()),
                ("Direction", tr.direction.clone()),
                ("Progress", format!("{:.0}%", tr.percent)),
            ],
            fmt,
        );
    })
}

fn print_send_config(global: &GlobalArgs, c: &SendConfigInfo) -> anyhow::Result<()> {
    emit_output(global, c, |fmt| {
        print_kv(
            &[
                ("Consent", c.consent.clone()),
                ("Inbox", c.inbox_path.clone()),
                ("Pin blobs", c.pin_blobs.to_string()),
            ],
            fmt,
        );
    })
}

fn human_size(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} {}", UNITS[i])
    } else {
        format!("{v:.1} {}", UNITS[i])
    }
}
