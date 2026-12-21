use std::fs;
use std::path::PathBuf;

use crate::server::common::local_api::PolicyOpRequest;
use anyhow::{Context, Result, bail};
use clap::Args;
use oath::cli::{GlobalArgs, Table, emit_output, print_kv};

use crate::client::cli::cmds::ipc_or_err;

#[derive(Args, Debug)]
pub struct PolicyPathArgs {
    pub path: PathBuf,
}

#[derive(Args, Debug)]
pub struct PolicyApplyArgs {
    pub path: PathBuf,
    #[arg(long)]
    pub force: bool,
    #[arg(long)]
    pub base_revision: Option<String>,
}

#[derive(Args, Debug)]
pub struct PolicyRollbackArgs {
    #[arg(long)]
    pub revision_id: String,
}

#[derive(Args, Debug)]
pub struct PolicySimulateArgs {
    pub path: PathBuf,
    #[arg(long)]
    pub from: String,
    #[arg(long)]
    pub to: String,
}

#[derive(Args, Debug)]
pub struct PolicyExportArgs {
    /// Local policy file for export, or omit for remote export
    pub path: Option<PathBuf>,
    #[arg(long = "export-format")]
    pub export_format: Option<String>,
    #[arg(long)]
    pub remote: bool,
}

pub async fn run_validate(
    args: PolicyPathArgs,
    state_dir: Option<&str>,
    global: &GlobalArgs,
) -> Result<()> {
    run_op("validate", &args.path, state_dir, None, global).await
}

pub async fn run_test(
    args: PolicyPathArgs,
    state_dir: Option<&str>,
    global: &GlobalArgs,
) -> Result<()> {
    run_op("test", &args.path, state_dir, None, global).await
}

pub async fn run_simulate(
    args: PolicySimulateArgs,
    state_dir: Option<&str>,
    global: &GlobalArgs,
) -> Result<()> {
    run_op(
        "simulate",
        &args.path,
        state_dir,
        Some((&args.from, &args.to)),
        global,
    )
    .await
}

pub async fn run_fmt(
    args: PolicyPathArgs,
    state_dir: Option<&str>,
    global: &GlobalArgs,
) -> Result<()> {
    let (path_contents, path_name) = read_policy_path(&args.path)?;
    let client = ipc_or_err(state_dir).await?;
    let req = PolicyOpRequest {
        op: "fmt".into(),
        path_contents: Some(path_contents),
        path_name: Some(path_name),
        format: None,
        from: None,
        to: None,
        force: None,
        base_revision: None,
        revision_id: None,
        json: global.is_json(),
    };
    let payload = client.policy_op(&req).await?;
    let formatted = payload
        .data
        .get("content")
        .and_then(|v| v.as_str())
        .context("missing formatted content")?;
    let out_path = if args.path.is_dir() {
        args.path.join("policy.json")
    } else {
        args.path.clone()
    };
    fs::write(&out_path, formatted).with_context(|| format!("write {}", out_path.display()))?;
    emit_output(global, &payload.data, |fmt| {
        print_kv(&[("Formatted", out_path.display().to_string())], fmt);
    })
}

pub async fn run_export(
    args: PolicyExportArgs,
    state_dir: Option<&str>,
    global: &GlobalArgs,
) -> Result<()> {
    let client = ipc_or_err(state_dir).await?;
    let (path_contents, path_name) = if let Some(path) = &args.path {
        let (contents, name) = read_policy_path(path)?;
        (Some(contents), Some(name))
    } else if args.remote {
        (None, None)
    } else {
        bail!("provide a policy path or --remote");
    };
    let req = PolicyOpRequest {
        op: "export".into(),
        path_contents,
        path_name,
        format: args.export_format,
        from: None,
        to: None,
        force: None,
        base_revision: None,
        revision_id: None,
        json: global.is_json(),
    };
    let payload = client.policy_op(&req).await?;
    emit_output(global, &payload.data, |_| {
        let content = payload
            .data
            .get("content")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .unwrap_or_else(|| serde_json::to_string_pretty(&payload.data).unwrap_or_default());
        print!("{content}");
    })
}

pub async fn run_apply(
    args: PolicyApplyArgs,
    state_dir: Option<&str>,
    global: &GlobalArgs,
) -> Result<()> {
    let (path_contents, path_name) = read_policy_path(&args.path)?;
    let client = ipc_or_err(state_dir).await?;
    let req = PolicyOpRequest {
        op: "apply".into(),
        path_contents: Some(path_contents),
        path_name: Some(path_name),
        format: None,
        from: None,
        to: None,
        force: Some(args.force),
        base_revision: args.base_revision,
        revision_id: None,
        json: global.is_json(),
    };
    let payload = client.policy_op(&req).await?;
    if payload.data.get("conflict").and_then(|v| v.as_bool()) == Some(true) {
        emit_output(global, &payload.data, |_| {
            eprintln!("drift detected - re-run with --force to overwrite");
        })?;
        bail!("409 conflict: policy drift detected");
    }
    print_policy_result("apply", global, &payload.data)
}

pub async fn run_rollback(
    args: PolicyRollbackArgs,
    state_dir: Option<&str>,
    global: &GlobalArgs,
) -> Result<()> {
    let client = ipc_or_err(state_dir).await?;
    let req = PolicyOpRequest {
        op: "rollback".into(),
        path_contents: None,
        path_name: None,
        format: None,
        from: None,
        to: None,
        force: None,
        base_revision: None,
        revision_id: Some(args.revision_id),
        json: global.is_json(),
    };
    let payload = client.policy_op(&req).await?;
    print_policy_result("rollback", global, &payload.data)
}

async fn run_op(
    op: &str,
    path: &PathBuf,
    state_dir: Option<&str>,
    simulate: Option<(&str, &str)>,
    global: &GlobalArgs,
) -> Result<()> {
    let (path_contents, path_name) = read_policy_path(path)?;
    let client = ipc_or_err(state_dir).await?;
    let req = PolicyOpRequest {
        op: op.into(),
        path_contents: Some(path_contents),
        path_name: Some(path_name),
        format: None,
        from: simulate.map(|(f, _)| f.to_string()),
        to: simulate.map(|(_, t)| t.to_string()),
        force: None,
        base_revision: None,
        revision_id: None,
        json: global.is_json(),
    };
    let payload = client.policy_op(&req).await?;
    print_policy_result(op, global, &payload.data)
}

pub fn read_policy_path(path: &PathBuf) -> Result<(String, String)> {
    if path.is_file() {
        let content =
            fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
        return Ok((
            content,
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("policy.json")
                .to_string(),
        ));
    }
    if path.is_dir() {
        let mut entries: Vec<_> = fs::read_dir(path)
            .with_context(|| format!("read dir {}", path.display()))?
            .filter_map(|e| e.ok())
            .collect();
        entries.sort_by_key(|e| e.path());
        for entry in entries {
            let p = entry.path();
            if p.is_file() {
                let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
                if matches!(ext, "json" | "hcl" | "yaml" | "yml") {
                    let content =
                        fs::read_to_string(&p).with_context(|| format!("read {}", p.display()))?;
                    return Ok((
                        content,
                        p.file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("policy.json")
                            .to_string(),
                    ));
                }
            }
        }
        bail!("no policy files found under {}", path.display());
    }
    bail!("path not found: {}", path.display())
}

fn print_policy_result(op: &str, global: &GlobalArgs, data: &serde_json::Value) -> Result<()> {
    emit_output(global, data, |fmt| match op {
        "validate" => {
            let valid = data.get("valid").and_then(|v| v.as_bool()).unwrap_or(false);
            let hash = data.get("hash").and_then(|v| v.as_str()).unwrap_or("-");
            print_kv(
                &[("Valid", valid.to_string()), ("Hash", hash.to_owned())],
                fmt,
            );
        }
        "test" => {
            let mut t = Table::new(&["CASE", "STATUS", "MESSAGE"]);
            if let Some(results) = data.get("results").and_then(|v| v.as_array()) {
                for case in results {
                    let name = case.get("name").and_then(|v| v.as_str()).unwrap_or("?");
                    let passed = case
                        .get("passed")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    let msg = case.get("message").and_then(|v| v.as_str()).unwrap_or("-");
                    t.row([name, if passed { "PASS" } else { "FAIL" }, msg]);
                }
            }
            t.print(fmt);
        }
        "simulate" => {
            let verdict = data.get("verdict").and_then(|v| v.as_str()).unwrap_or("?");
            print_kv(&[("Verdict", verdict.to_owned())], fmt);
        }
        _ => {
            print_kv(&[(op, data.to_string())], fmt);
        }
    })
}
