use anyhow::Result;
use clap::Subcommand;
use oath::cli::{GlobalArgs, Table, emit_output, print_kv};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::client::cli::server_config::{WARP_APP, encode_uri_component};

#[derive(Subcommand, Debug)]
pub enum OrgCommand {
    /// List organizations
    #[command(alias = "list")]
    Ls,
    /// Create an organization
    #[command(aliases = ["add", "new"])]
    Create {
        #[arg(long)]
        name: String,
        #[arg(long)]
        slug: String,
        #[arg(long)]
        id: Option<String>,
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        quick_enroll: bool,
    },
    /// Delete an organization by id or slug
    #[command(aliases = ["delete", "remove"])]
    Rm { org: String },
    /// Manage overlay networks
    Network {
        #[command(subcommand)]
        command: OrgNetworkCommand,
    },
    /// Manage custom domains
    Domain {
        #[command(subcommand)]
        command: OrgDomainCommand,
    },
    /// Manage users
    User {
        #[command(subcommand)]
        command: OrgUserCommand,
    },
    /// Manage node groups
    Group {
        #[command(subcommand)]
        command: OrgGroupCommand,
    },
    /// Manage organization roles
    Role {
        #[command(subcommand)]
        command: OrgRoleCommand,
    },
    /// Manage scoped API keys
    #[command(name = "api-key")]
    ApiKey {
        #[command(subcommand)]
        command: OrgApiKeyCommand,
    },
}

#[derive(Subcommand, Debug)]
pub enum OrgNetworkCommand {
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
        #[arg(long, default_value = "10.7.0.0/24")]
        cidr: String,
        #[arg(long, default_value_t = 1280)]
        mtu: i32,
        #[arg(long, default_value = "allow")]
        default_action: String,
    },
    #[command(aliases = ["delete", "remove"])]
    Rm {
        id: Uuid,
    },
    Validate {
        id: Uuid,
    },
}

#[derive(Subcommand, Debug)]
pub enum OrgDomainCommand {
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
        domain: String,
        #[arg(long)]
        edge: Option<Uuid>,
        #[arg(long, default_value = "acme_http01")]
        tls_mode: String,
    },
    #[command(aliases = ["delete", "remove"])]
    Rm { id: Uuid },
}

#[derive(Subcommand, Debug)]
pub enum OrgUserCommand {
    #[command(alias = "list")]
    Ls,
    Invite {
        #[arg(long)]
        name: String,
        #[arg(long)]
        email: String,
        #[arg(long, default_value = "member")]
        role: String,
        #[arg(long)]
        org: Option<String>,
    },
    #[command(name = "set-role")]
    SetRole {
        user_id: String,
        #[arg(long)]
        role: String,
    },
    #[command(aliases = ["delete", "remove"])]
    Rm { user_id: String },
}

#[derive(Subcommand, Debug)]
pub enum OrgGroupCommand {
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
        #[arg(long, default_value = "")]
        description: String,
        #[arg(long = "endpoint")]
        endpoints: Vec<String>,
    },
    #[command(aliases = ["delete", "remove"])]
    Rm { id: Uuid },
}

#[derive(Subcommand, Debug)]
pub enum OrgRoleCommand {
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
        name: String,
        #[arg(long, default_value_t = 50)]
        position: i32,
        #[arg(long = "permission")]
        permissions: Vec<String>,
    },
    #[command(aliases = ["delete", "remove"])]
    Rm { id: String },
}

#[derive(Subcommand, Debug)]
pub enum OrgApiKeyCommand {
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
        #[arg(long = "scope")]
        scopes: Vec<String>,
        #[arg(long, default_value_t = 90)]
        ttl_days: i64,
    },
    #[command(aliases = ["revoke", "delete", "remove"])]
    Rm { id: Uuid },
}

fn with_org_query(base: &str, org: Option<&str>) -> String {
    match org {
        Some(o) => format!("{base}?org={}", encode_uri_component(o)),
        None => base.to_owned(),
    }
}

pub async fn run_org(global: &GlobalArgs, cmd: OrgCommand) -> Result<()> {
    let api = global.api_client(WARP_APP, "warp").await?;
    match cmd {
        OrgCommand::Ls => {
            let val = api.get_json("/api/v1/admin/orgs").await?;
            emit_output(global, &val, |fmt| {
                let mut t = Table::new(&["ID", "SLUG", "NAME", "QUICK_ENROLL"]);
                if let Some(arr) = val["organizations"].as_array() {
                    for row in arr {
                        t.row([
                            row["id"].as_str().unwrap_or("-"),
                            row["slug"].as_str().unwrap_or("-"),
                            row["name"].as_str().unwrap_or("-"),
                            &row["quick_enroll_enabled"].to_string(),
                        ]);
                    }
                }
                t.print(fmt);
            })
        }
        OrgCommand::Create {
            name,
            slug,
            id,
            quick_enroll,
        } => {
            let val = api
                .post_json(
                    "/api/v1/admin/orgs",
                    &json!({ "name": name, "slug": slug, "id": id, "quick_enroll": quick_enroll }),
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("ID", val["id"].as_str().unwrap_or("-").to_owned()),
                        ("Slug", val["slug"].as_str().unwrap_or("-").to_owned()),
                        ("Name", val["name"].as_str().unwrap_or("-").to_owned()),
                    ],
                    fmt,
                );
            })
        }
        OrgCommand::Rm { org } => {
            let val = api
                .request_json::<Value>(
                    reqwest::Method::DELETE,
                    &format!("/api/v1/admin/orgs/{}", encode_uri_component(&org)),
                    None,
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(&[("Deleted organization", org)], fmt);
            })
        }
        OrgCommand::Network { command } => match command {
            OrgNetworkCommand::Ls { org } => {
                let val = api
                    .get_json(&with_org_query("/api/v1/admin/networks", org.as_deref()))
                    .await?;
                emit_output(global, &val, |fmt| {
                    let mut t = Table::new(&["ID", "ORG", "NAME", "CIDR", "DEFAULT"]);
                    if let Some(arr) = val["networks"].as_array() {
                        for row in arr {
                            t.row([
                                row["id"].as_str().unwrap_or("-"),
                                row["organization_id"].as_str().unwrap_or("-"),
                                row["name"].as_str().unwrap_or("-"),
                                row["cidr"].as_str().unwrap_or("-"),
                                row["default_action"].as_str().unwrap_or("-"),
                            ]);
                        }
                    }
                    t.print(fmt);
                })
            }
            OrgNetworkCommand::Create {
                org,
                name,
                cidr,
                mtu,
                default_action,
            } => {
                let val = api
                    .post_json(
                        "/api/v1/admin/networks",
                        &json!({
                            "org": org,
                            "name": name,
                            "cidr": cidr,
                            "mtu": mtu,
                            "default_action": default_action,
                        }),
                    )
                    .await?;
                emit_output(global, &val, |fmt| {
                    print_kv(
                        &[
                            ("ID", val["id"].as_str().unwrap_or("-").to_owned()),
                            ("Name", val["name"].as_str().unwrap_or("-").to_owned()),
                            ("CIDR", val["cidr"].as_str().unwrap_or("-").to_owned()),
                        ],
                        fmt,
                    );
                })
            }
            OrgNetworkCommand::Rm { id } => {
                let val = api
                    .request_json::<Value>(
                        reqwest::Method::DELETE,
                        &format!("/api/v1/admin/networks/{id}"),
                        None,
                    )
                    .await?;
                emit_output(global, &val, |fmt| {
                    print_kv(&[("Deleted network", id.to_string())], fmt);
                })
            }
            OrgNetworkCommand::Validate { id } => {
                let val = api
                    .post_json(&format!("/api/v1/admin/networks/{id}/validate"), &json!({}))
                    .await?;
                emit_output(global, &val, |fmt| {
                    print_kv(
                        &[
                            ("Network", id.to_string()),
                            (
                                "Org",
                                val["organization_id"].as_str().unwrap_or("-").to_owned(),
                            ),
                            ("Version", val["version"].to_string()),
                            ("Devices", val["device_count"].to_string()),
                        ],
                        fmt,
                    );
                })
            }
        },
        OrgCommand::Domain { command } => match command {
            OrgDomainCommand::Ls { org } => {
                let val = api
                    .get_json(&with_org_query("/api/v1/admin/domains", org.as_deref()))
                    .await?;
                emit_output(global, &val, |fmt| {
                    let mut t = Table::new(&["ID", "ORG", "DOMAIN", "TLS", "VERIFIED"]);
                    if let Some(arr) = val["domains"].as_array() {
                        for row in arr {
                            t.row([
                                row["id"].as_str().unwrap_or("-"),
                                row["organization_id"].as_str().unwrap_or("-"),
                                row["domain"].as_str().unwrap_or("-"),
                                row["tls_mode"].as_str().unwrap_or("-"),
                                &row["verified"].to_string(),
                            ]);
                        }
                    }
                    t.print(fmt);
                })
            }
            OrgDomainCommand::Add {
                org,
                domain,
                edge,
                tls_mode,
            } => {
                let val = api
                    .post_json(
                        "/api/v1/admin/domains",
                        &json!({ "org": org, "domain": domain, "edge": edge, "tls_mode": tls_mode }),
                    )
                    .await?;
                emit_output(global, &val, |fmt| {
                    print_kv(
                        &[
                            ("ID", val["id"].as_str().unwrap_or("-").to_owned()),
                            ("Domain", val["domain"].as_str().unwrap_or("-").to_owned()),
                        ],
                        fmt,
                    );
                })
            }
            OrgDomainCommand::Rm { id } => {
                let val = api
                    .request_json::<Value>(
                        reqwest::Method::DELETE,
                        &format!("/api/v1/admin/domains/{id}"),
                        None,
                    )
                    .await?;
                emit_output(global, &val, |fmt| {
                    print_kv(&[("Deleted domain", id.to_string())], fmt);
                })
            }
        },
        OrgCommand::User { command } => match command {
            OrgUserCommand::Ls => {
                let val = api.get_json("/api/v1/admin/users").await?;
                emit_output(global, &val, |fmt| {
                    let mut t = Table::new(&["ID", "NAME", "EMAIL", "ROLE", "STATUS"]);
                    if let Some(arr) = val["users"].as_array() {
                        for row in arr {
                            t.row([
                                row["id"].as_str().unwrap_or("-"),
                                row["name"].as_str().unwrap_or("-"),
                                row["email"].as_str().unwrap_or("-"),
                                row["role"].as_str().unwrap_or("-"),
                                row["status"].as_str().unwrap_or("-"),
                            ]);
                        }
                    }
                    t.print(fmt);
                })
            }
            OrgUserCommand::Invite {
                name,
                email,
                role,
                org,
            } => {
                let val = api
                    .post_json(
                        "/api/v1/admin/users",
                        &json!({ "name": name, "email": email, "role": role, "org": org }),
                    )
                    .await?;
                emit_output(global, &val, |fmt| {
                    print_kv(
                        &[
                            ("ID", val["id"].as_str().unwrap_or("-").to_owned()),
                            ("Email", val["email"].as_str().unwrap_or("-").to_owned()),
                            ("Role", val["role"].as_str().unwrap_or("-").to_owned()),
                        ],
                        fmt,
                    );
                })
            }
            OrgUserCommand::SetRole { user_id, role } => {
                let val = api
                    .patch_json(
                        &format!(
                            "/api/v1/admin/users/{}/role",
                            encode_uri_component(&user_id)
                        ),
                        &json!({ "role": role }),
                    )
                    .await?;
                emit_output(global, &val, |fmt| {
                    print_kv(&[("User", user_id), ("Role", role)], fmt);
                })
            }
            OrgUserCommand::Rm { user_id } => {
                let val = api
                    .request_json::<Value>(
                        reqwest::Method::DELETE,
                        &format!("/api/v1/admin/users/{}", encode_uri_component(&user_id)),
                        None,
                    )
                    .await?;
                emit_output(global, &val, |fmt| {
                    print_kv(&[("Deleted user", user_id)], fmt);
                })
            }
        },
        OrgCommand::Group { command } => match command {
            OrgGroupCommand::Ls { org } => {
                let val = api
                    .get_json(&with_org_query("/api/v1/admin/groups", org.as_deref()))
                    .await?;
                emit_output(global, &val, |fmt| {
                    let mut t = Table::new(&["ID", "ORG", "NAME", "ENDPOINTS"]);
                    if let Some(arr) = val["groups"].as_array() {
                        for row in arr {
                            let cnt = row["endpoint_ids"].as_array().map_or(0, Vec::len);
                            t.row([
                                row["id"].as_str().unwrap_or("-"),
                                row["organization_id"].as_str().unwrap_or("-"),
                                row["name"].as_str().unwrap_or("-"),
                                &cnt.to_string(),
                            ]);
                        }
                    }
                    t.print(fmt);
                })
            }
            OrgGroupCommand::Add {
                org,
                network,
                name,
                description,
                endpoints,
            } => {
                let val = api
                    .post_json(
                        "/api/v1/admin/groups",
                        &json!({
                            "org": org,
                            "network": network,
                            "name": name,
                            "description": description,
                            "endpoints": endpoints,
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
            OrgGroupCommand::Rm { id } => {
                let val = api
                    .request_json::<Value>(
                        reqwest::Method::DELETE,
                        &format!("/api/v1/admin/groups/{id}"),
                        None,
                    )
                    .await?;
                emit_output(global, &val, |fmt| {
                    print_kv(&[("Deleted group", id.to_string())], fmt);
                })
            }
        },
        OrgCommand::Role { command } => match command {
            OrgRoleCommand::Ls { org } => {
                let val = api
                    .get_json(&with_org_query("/api/v1/admin/roles", org.as_deref()))
                    .await?;
                emit_output(global, &val, |fmt| {
                    let mut t = Table::new(&["ID", "ORG", "NAME", "POS", "PERMISSIONS"]);
                    if let Some(arr) = val["roles"].as_array() {
                        for row in arr {
                            let perms = row["permissions"]
                                .as_array()
                                .map(|a| {
                                    a.iter()
                                        .filter_map(Value::as_str)
                                        .collect::<Vec<_>>()
                                        .join(",")
                                })
                                .unwrap_or_default();
                            t.row([
                                row["id"].as_str().unwrap_or("-"),
                                row["organization_id"].as_str().unwrap_or("-"),
                                row["name"].as_str().unwrap_or("-"),
                                &row["position"].to_string(),
                                perms.as_str(),
                            ]);
                        }
                    }
                    t.print(fmt);
                })
            }
            OrgRoleCommand::Add {
                org,
                name,
                position,
                permissions,
            } => {
                let val = api
                    .post_json(
                        "/api/v1/admin/roles",
                        &json!({
                            "org": org,
                            "name": name,
                            "position": position,
                            "permissions": permissions,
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
            OrgRoleCommand::Rm { id } => {
                let val = api
                    .request_json::<Value>(
                        reqwest::Method::DELETE,
                        &format!("/api/v1/admin/roles/{}", encode_uri_component(&id)),
                        None,
                    )
                    .await?;
                emit_output(global, &val, |fmt| {
                    print_kv(&[("Deleted role", id)], fmt);
                })
            }
        },
        OrgCommand::ApiKey { command } => match command {
            OrgApiKeyCommand::Ls { org } => {
                let val = api
                    .get_json(&with_org_query("/api/v1/admin/api-keys", org.as_deref()))
                    .await?;
                emit_output(global, &val, |fmt| {
                    let mut t = Table::new(&["ID", "ORG", "NAME", "PREFIX", "EXPIRES", "REVOKED"]);
                    if let Some(arr) = val["api_keys"].as_array() {
                        for row in arr {
                            t.row([
                                row["id"].as_str().unwrap_or("-"),
                                row["organization_id"].as_str().unwrap_or("-"),
                                row["name"].as_str().unwrap_or("-"),
                                row["prefix"].as_str().unwrap_or("-"),
                                row["expires_at"].as_str().unwrap_or("-"),
                                if row["revoked_at"].is_null() {
                                    "no"
                                } else {
                                    "yes"
                                },
                            ]);
                        }
                    }
                    t.print(fmt);
                })
            }
            OrgApiKeyCommand::Create {
                org,
                name,
                scopes,
                ttl_days,
            } => {
                let val = api
                    .post_json(
                        "/api/v1/admin/api-keys",
                        &json!({ "org": org, "name": name, "scopes": scopes, "ttl_days": ttl_days }),
                    )
                    .await?;
                emit_output(global, &val, |fmt| {
                    print_kv(
                        &[
                            (
                                "ID",
                                val["api_key"]["id"].as_str().unwrap_or("-").to_owned(),
                            ),
                            ("Secret", val["secret"].as_str().unwrap_or("-").to_owned()),
                            (
                                "Expires",
                                val["expires_at"].as_str().unwrap_or("-").to_owned(),
                            ),
                        ],
                        fmt,
                    );
                })
            }
            OrgApiKeyCommand::Rm { id } => {
                let val = api
                    .request_json::<Value>(
                        reqwest::Method::DELETE,
                        &format!("/api/v1/admin/api-keys/{id}"),
                        None,
                    )
                    .await?;
                emit_output(global, &val, |fmt| {
                    print_kv(&[("Revoked API key", id.to_string())], fmt);
                })
            }
        },
    }
}
