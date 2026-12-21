use std::collections::BTreeMap;
use std::io::Read;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use clap::Subcommand;
use oath::cli::{
    AuthLoginArgs, AuthLogoutArgs, AuthProfileCommand, GlobalArgs, Table, emit_output, print_kv,
    print_whoami_human, run_standard_login, run_standard_logout, run_standard_migrate_secrets,
    run_standard_profile, run_standard_status,
};
use serde_json::{Value, json};

use crate::client::cli::server_config::{WARP_APP, encode_uri_component};
use crate::server::admin::{parse_resource_grant, parse_ttl_secs};
use crate::server::control::jwt::{ReadWriteAdmin, WarpAccess};
use crate::server::control::user_auth::SSH_LOGIN_NAMESPACE;

#[derive(Subcommand, Debug)]
pub enum AuthCommand {
    /// Authenticate and store credentials in XDG state storage
    Login(AuthLoginArgs),
    /// Remove local credentials (and optionally revoke remotely or clear SSO)
    Logout(AuthLogoutArgs),
    /// Show the authenticated identity on the selected server
    Whoami,
    /// Show local auth status, credential backend, and server reachability
    Status,
    /// Manage named server profiles
    Profile {
        #[command(subcommand)]
        command: AuthProfileCommand,
    },
    /// Manage registered SSH keys for `warp auth login --ssh`
    #[command(name = "ssh-key")]
    SshKey {
        #[command(subcommand)]
        command: SshKeyCommand,
    },
    /// Manage PQ JWS auth tokens via the control plane HTTP API
    Token {
        #[command(subcommand)]
        command: TokenCommand,
    },
    /// Move legacy plaintext tokens out of ~/.config into XDG state storage
    #[command(name = "migrate-secrets")]
    MigrateSecrets,
}

#[derive(Subcommand, Debug)]
pub enum SshKeyCommand {
    /// List registered SSH keys
    #[command(alias = "list")]
    Ls {
        #[arg(long)]
        subject: Option<String>,
    },
    /// Register an OpenSSH public key with optional WarpAccess scoping
    #[command(aliases = ["create", "new"])]
    Add {
        name: String,
        /// Path to public key file, or `-` to read from stdin
        pubkey: PathBuf,
        /// Grant admin privileges (requires caller admin)
        #[arg(long, default_value_t = false)]
        admin: bool,
        /// Scoped organization grant (`<org-glob>:<read|write|admin|rw|*>`, repeatable)
        #[arg(long = "org")]
        orgs: Vec<String>,
        /// Scoped network grant (`<net-glob>:<read|write|admin|rw|*>`, repeatable)
        #[arg(long = "network")]
        networks: Vec<String>,
    },
    /// Revoke a registered SSH key by ID
    #[command(aliases = ["revoke", "delete", "remove"])]
    Rm { id: String },
}

#[derive(Subcommand, Debug)]
pub enum TokenCommand {
    /// List recorded PQ auth tokens
    #[command(alias = "list")]
    Ls {
        #[arg(long)]
        subject: Option<String>,
    },
    /// Show metadata for one token by JTI
    #[command(aliases = ["get", "info", "view"])]
    Show { jti: String },
    /// Create a scoped PQ auth token
    #[command(aliases = ["add", "new"])]
    Create {
        #[arg(long)]
        sub: Option<String>,
        #[arg(long, default_value = "cli-token")]
        name: String,
        #[arg(long)]
        alg: Option<String>,
        #[arg(long, default_value = "30d")]
        ttl: String,
        #[arg(long, default_value_t = false)]
        admin: bool,
        #[arg(long = "org")]
        orgs: Vec<String>,
        #[arg(long = "network")]
        networks: Vec<String>,
        #[arg(long = "aud")]
        audiences: Vec<String>,
    },
    /// Rotate an existing token by JTI
    Rotate { jti: String },
    /// Revoke a token by JTI
    #[command(aliases = ["rm", "delete", "remove"])]
    Revoke { jti: String },
}

pub async fn run_auth(global: &GlobalArgs, cmd: AuthCommand) -> Result<()> {
    match cmd {
        AuthCommand::Login(args) => {
            run_standard_login(WARP_APP, global, &args, SSH_LOGIN_NAMESPACE, false).await
        }
        AuthCommand::Logout(args) => run_standard_logout(WARP_APP, global, &args).await,
        AuthCommand::Whoami => run_whoami(global).await,
        AuthCommand::Status => run_standard_status(WARP_APP, global, "warp").await,
        AuthCommand::Profile { command } => run_standard_profile(WARP_APP, global, &command),
        AuthCommand::SshKey { command } => run_ssh_key(global, command).await,
        AuthCommand::Token { command } => run_token(global, command).await,
        AuthCommand::MigrateSecrets => run_standard_migrate_secrets(WARP_APP, global),
    }
}

pub async fn run_whoami(global: &GlobalArgs) -> Result<()> {
    let api = global.api_client(WARP_APP, "warp").await?;
    let val = api.get_json("/api/v1/auth/whoami").await?;
    emit_output(global, &val, |fmt| print_whoami_human(&val, fmt))
}

fn build_warp_access(orgs: &[String], networks: &[String]) -> Result<Option<WarpAccess>> {
    if orgs.is_empty() && networks.is_empty() {
        return Ok(None);
    }
    let mut org_map: BTreeMap<String, ReadWriteAdmin> = BTreeMap::new();
    for item in orgs {
        let (pat, p) = parse_resource_grant(item)?;
        org_map.entry(pat).or_default().merge_or(&p);
    }
    let mut net_map: BTreeMap<String, ReadWriteAdmin> = BTreeMap::new();
    for item in networks {
        let (pat, p) = parse_resource_grant(item)?;
        net_map.entry(pat).or_default().merge_or(&p);
    }
    Ok(Some(WarpAccess {
        orgs: org_map,
        networks: net_map,
    }))
}

async fn run_ssh_key(global: &GlobalArgs, cmd: SshKeyCommand) -> Result<()> {
    let api = global.api_client(WARP_APP, "warp").await?;
    match cmd {
        SshKeyCommand::Ls { subject } => {
            let path = match subject {
                Some(s) => format!("/api/v1/auth/ssh-keys?subject={}", encode_uri_component(&s)),
                None => "/api/v1/auth/ssh-keys".into(),
            };
            let val = api.get_json(&path).await?;
            emit_output(global, &val, |fmt| {
                let mut t = Table::new(&["ID", "SUBJECT", "NAME", "ADMIN", "FINGERPRINT"]);
                if let Some(arr) = val.get("ssh_keys").and_then(Value::as_array) {
                    for row in arr {
                        t.row([
                            row["id"].as_str().unwrap_or("-"),
                            row["subject"].as_str().unwrap_or("-"),
                            row["name"].as_str().unwrap_or("-"),
                            &row["admin"].to_string(),
                            row["fingerprint"].as_str().unwrap_or("-"),
                        ]);
                    }
                }
                t.print(fmt);
            })
        }
        SshKeyCommand::Add {
            name,
            pubkey,
            admin,
            orgs,
            networks,
        } => {
            let key_text = if pubkey.as_os_str() == "-" {
                let mut buf = String::new();
                std::io::stdin().read_to_string(&mut buf)?;
                buf.trim().to_owned()
            } else {
                std::fs::read_to_string(&pubkey)
                    .with_context(|| format!("reading public key {}", pubkey.display()))?
                    .trim()
                    .to_owned()
            };
            if key_text.is_empty() {
                bail!("public key is empty");
            }
            let perms = build_warp_access(&orgs, &networks)?;
            let mut body = json!({
                "name": name,
                "public_key": key_text,
                "admin": admin,
            });
            if let Some(p) = perms {
                body["permissions"] = serde_json::to_value(p)?;
            }
            let val = api.post_json("/api/v1/auth/ssh-keys", &body).await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("ID", val["id"].as_str().unwrap_or("-").to_owned()),
                        ("Name", val["name"].as_str().unwrap_or("-").to_owned()),
                        ("Subject", val["subject"].as_str().unwrap_or("-").to_owned()),
                        (
                            "Fingerprint",
                            val["fingerprint"].as_str().unwrap_or("-").to_owned(),
                        ),
                    ],
                    fmt,
                );
            })
        }
        SshKeyCommand::Rm { id } => {
            let key_id =
                uuid::Uuid::parse_str(&id).with_context(|| format!("invalid SSH key id {id:?}"))?;
            api.delete(&format!("/api/v1/auth/ssh-keys/{key_id}"))
                .await?;
            let out = json!({ "revoked": id });
            emit_output(global, &out, |fmt| {
                print_kv(&[("Revoked SSH key", id)], fmt);
            })
        }
    }
}

async fn run_token(global: &GlobalArgs, cmd: TokenCommand) -> Result<()> {
    let api = global.api_client(WARP_APP, "warp").await?;
    match cmd {
        TokenCommand::Ls { subject } => {
            let path = match subject {
                Some(s) => format!("/api/v1/tokens?subject={}", encode_uri_component(&s)),
                None => "/api/v1/tokens".into(),
            };
            let val = api.get_json(&path).await?;
            emit_output(global, &val, |fmt| {
                let mut t = Table::new(&["JTI", "SUBJECT", "NAME", "EXPIRES", "STATUS"]);
                if let Some(arr) = val.get("tokens").and_then(Value::as_array) {
                    for row in arr {
                        let status = if row["revoked"].as_i64().unwrap_or(0) != 0 {
                            "revoked"
                        } else {
                            "active"
                        };
                        t.row([
                            row["jti"].as_str().unwrap_or("-"),
                            row["subject"].as_str().unwrap_or("-"),
                            row["name"].as_str().unwrap_or("-"),
                            &row["expires_at"].to_string(),
                            status,
                        ]);
                    }
                }
                t.print(fmt);
            })
        }
        TokenCommand::Show { jti } => {
            let val = api
                .get_json(&format!("/api/v1/tokens/{}", encode_uri_component(&jti)))
                .await?;
            emit_output(global, &val, |fmt| {
                let status = if val["revoked"].as_i64().unwrap_or(0) != 0 {
                    "revoked"
                } else {
                    "active"
                };
                print_kv(
                    &[
                        ("JTI", val["jti"].as_str().unwrap_or("-").to_owned()),
                        ("Subject", val["subject"].as_str().unwrap_or("-").to_owned()),
                        ("Name", val["name"].as_str().unwrap_or("-").to_owned()),
                        ("Expires", val["expires_at"].to_string()),
                        ("Status", status.to_owned()),
                    ],
                    fmt,
                );
            })
        }
        TokenCommand::Create {
            sub,
            name,
            alg,
            ttl,
            admin,
            orgs,
            networks,
            audiences,
        } => {
            let ttl_secs = parse_ttl_secs(&ttl)?;
            if ttl_secs <= 0 {
                bail!("ttl must be positive");
            }
            let perms = build_warp_access(&orgs, &networks)?;
            let mut body = json!({
                "name": name,
                "ttl_seconds": ttl_secs as u64,
                "admin": admin,
                "audiences": audiences,
            });
            if let Some(s) = sub {
                body["sub"] = json!(s);
            }
            if let Some(a) = alg {
                body["alg"] = json!(a);
            }
            if let Some(p) = perms {
                body["permissions"] = serde_json::to_value(p)?;
            }
            let val = api.post_json("/api/v1/tokens", &body).await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("Token", val["token"].as_str().unwrap_or("-").to_owned()),
                        ("JTI", val["jti"].as_str().unwrap_or("-").to_owned()),
                        ("Subject", val["sub"].as_str().unwrap_or("-").to_owned()),
                        ("Alg", val["alg"].as_str().unwrap_or("-").to_owned()),
                        ("Expires", val["expires_at"].to_string()),
                    ],
                    fmt,
                );
            })
        }
        TokenCommand::Rotate { jti } => {
            let val = api
                .post_json(
                    &format!("/api/v1/tokens/{}/rotate", encode_uri_component(&jti)),
                    &json!({}),
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("Rotated From", jti),
                        ("Token", val["token"].as_str().unwrap_or("-").to_owned()),
                        ("New JTI", val["jti"].as_str().unwrap_or("-").to_owned()),
                        ("Expires", val["expires_at"].to_string()),
                    ],
                    fmt,
                );
            })
        }
        TokenCommand::Revoke { jti } => {
            api.delete(&format!("/api/v1/tokens/{}", encode_uri_component(&jti)))
                .await?;
            let out = json!({ "jti": jti, "revoked": true });
            emit_output(global, &out, |fmt| {
                print_kv(&[("Revoked", jti)], fmt);
            })
        }
    }
}
