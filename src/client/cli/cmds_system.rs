use anyhow::Result;
use clap::Subcommand;
use clap_complete::Shell;
use oath::cli::{GlobalArgs, emit_output, print_kv};
use serde_json::json;

use crate::client::cli::server_config::WARP_APP;

#[derive(Subcommand, Debug)]
pub enum SystemCommand {
    /// Check control-plane health (/healthz and /readyz)
    Health,
    /// Show control-plane summary statistics
    Stats,
    /// Fetch full control-plane inventory snapshot
    Snapshot,
    /// Fetch OpenAPI 3.1 schema (/api/v1/schema)
    Schema,
    /// Generate shell completions
    Completions { shell: Shell },
}

pub async fn run_system(global: &GlobalArgs, cmd: SystemCommand) -> Result<()> {
    let api = global.api_client(WARP_APP, "warp").await?;
    match cmd {
        SystemCommand::Health => {
            let health = api.get_json("/healthz").await?;
            let ready = api
                .get_json("/readyz")
                .await
                .unwrap_or_else(|_| json!({ "status": "degraded" }));
            let out = json!({ "healthz": health, "readyz": ready });
            emit_output(global, &out, |fmt| {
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
                        (
                            "Version",
                            health["version"].as_str().unwrap_or("-").to_owned(),
                        ),
                    ],
                    fmt,
                );
            })
        }
        SystemCommand::Stats => {
            let val = api.get_json("/api/v1/admin/stats").await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("Organizations", val["organizations"].to_string()),
                        ("Networks", val["networks"].to_string()),
                        (
                            "Devices",
                            format!(
                                "{} ({} online)",
                                val["devices_total"], val["devices_online"]
                            ),
                        ),
                        (
                            "Edges",
                            format!("{} ({} healthy)", val["edges_total"], val["edges_healthy"]),
                        ),
                        (
                            "Relays",
                            format!(
                                "{} ({} healthy)",
                                val["relays_total"], val["relays_healthy"]
                            ),
                        ),
                        (
                            "Tunnels",
                            format!(
                                "{} ({} active)",
                                val["tunnels_total"], val["tunnels_active"]
                            ),
                        ),
                        ("Enroll Tokens", val["enrollment_tokens_active"].to_string()),
                        ("Policies", val["policies"].to_string()),
                    ],
                    fmt,
                );
            })
        }
        SystemCommand::Snapshot => {
            let val = api.get_json("/api/v1/admin/snapshot").await?;
            emit_output(global, &val, |fmt| {
                let s = &val["stats"];
                print_kv(
                    &[
                        ("Organizations", s["organizations"].to_string()),
                        ("Networks", s["networks"].to_string()),
                        ("Devices", s["devices_total"].to_string()),
                        ("Edges", s["edges_total"].to_string()),
                        ("Relays", s["relays_total"].to_string()),
                        ("Tunnels", s["tunnels_total"].to_string()),
                        ("Policies", s["policies"].to_string()),
                        (
                            "Audit Logs",
                            val["audit_logs"].as_array().map_or(0, Vec::len).to_string(),
                        ),
                    ],
                    fmt,
                );
            })
        }
        SystemCommand::Schema => {
            let val = api.get_json("/api/v1/schema").await?;
            println!("{}", serde_json::to_string_pretty(&val)?);
            Ok(())
        }
        SystemCommand::Completions { .. } => unreachable!(),
    }
}
