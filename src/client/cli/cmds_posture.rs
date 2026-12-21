use std::fs;

use crate::server::common::local_api::PostureCheckRequest;
use anyhow::Context;
use clap::Args;
use oath::cli::{GlobalArgs, Table, emit_output, print_kv};

use crate::client::cli::cmds::ipc_or_err;

#[derive(Args, Debug)]
pub struct PostureCheckArgs {
    #[arg(long)]
    pub file: Option<std::path::PathBuf>,
}

pub async fn run_status(state_dir: Option<&str>, global: &GlobalArgs) -> anyhow::Result<()> {
    let client = ipc_or_err(state_dir).await?;
    let payload = client.posture_status().await?;
    let data = &payload.data;
    emit_output(global, data, |fmt| {
        let Some(rows) = data.get("attributes").and_then(|v| v.as_array()) else {
            println!("(none collected)");
            return;
        };
        if rows.is_empty() {
            println!("(none collected)");
            return;
        }
        let mut t = Table::new(&["ATTRIBUTE", "VALUE"]);
        for row in rows {
            let key = row.get("attribute").and_then(|v| v.as_str()).unwrap_or("?");
            let value = row
                .get("value")
                .map(|v| v.to_string().trim_matches('"').to_string())
                .unwrap_or_else(|| "?".into());
            t.row([key, value.as_str()]);
        }
        t.print(fmt);
    })
}

pub async fn run_check(
    args: PostureCheckArgs,
    state_dir: Option<&str>,
    global: &GlobalArgs,
) -> anyhow::Result<()> {
    let definitions_json = if let Some(path) = args.file {
        Some(fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?)
    } else {
        None
    };
    let client = ipc_or_err(state_dir).await?;
    let payload = client
        .posture_check(&PostureCheckRequest { definitions_json })
        .await?;
    let data = &payload.data;

    emit_output(global, data, |fmt| {
        let score = data.get("score").and_then(|v| v.as_u64()).unwrap_or(0);
        print_kv(&[("Score", score.to_string())], fmt);
        if let Some(results) = data.get("results").and_then(|v| v.as_array())
            && !results.is_empty()
        {
            let mut t = Table::new(&["RULE", "STATUS"]);
            for result in results {
                let name = result.get("name").and_then(|v| v.as_str()).unwrap_or("?");
                let passed = result
                    .get("passed")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                t.row([name, if passed { "pass" } else { "fail" }]);
            }
            t.print(fmt);
        }
    })
}
