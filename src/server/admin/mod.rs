pub(crate) mod extended;

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use base64::Engine;
use clap::{Args, Subcommand};
use ed25519_dalek::SigningKey;
use jiff::Timestamp;
use oath::cli::{GlobalArgs, Table, emit_output, print_kv};
use rand::RngExt;
use serde::Serialize;
use sqlx::SqlitePool;
use uuid::Uuid;

use crate::client::cli::server_config::write_private_file_atomic;
use crate::server::control::config::ServerFileConfig;
use crate::server::control::db::{connect_url, now_rfc3339, offset_rfc3339};
use crate::server::control::jwt::{
    HS512_MIN_KEY_LEN, ReadWriteAdmin, ServworksClaims, TokenAlg, TokenVerifier, WarpAccess,
    generate_hs512_key_b64, generate_mldsa65_keypair_b64, load_hmac_key_file,
    load_mldsa65_secret_file,
};
use crate::server::control::token_hash::hash_token;
use extended::{
    ApiKeySummary, AuditLogSummary, CaAdminCommand, DomainSummary, HostnameRouteSummary,
    InternalCaSummary, NodeGroupSummary, OpsSnapshotSummary, PolicyRuleSummary,
    PostureDefinitionSummary, PostureEvaluationSummary, RoleSummary, ServeSummary,
    SshPolicySummary, SshSessionSummary, SubnetRouteSummary, TagDefinitionSummary, TransferSummary,
    TunnelRuleSummary, UserSummary,
};

pub const MIGRATIONS: &[(&str, &str)] = &[
    ("0001_init.sql", include_str!("../migrations/0001_init.sql")),
    (
        "0002_unified_auth.sql",
        include_str!("../migrations/0002_unified_auth.sql"),
    ),
    (
        "0003_s3_offload.sql",
        include_str!("../migrations/0003_s3_offload.sql"),
    ),
    (
        "0004_ssh_key_parent_jti.sql",
        include_str!("../migrations/0004_ssh_key_parent_jti.sql"),
    ),
    (
        "0005_token_parent_jti_and_scope.sql",
        include_str!("../migrations/0005_token_parent_jti_and_scope.sql"),
    ),
];

pub(crate) const SYSTEM_USER_ID: &str = "warp-system";
const DEFAULT_DATABASE_URL: &str = "sqlite:///var/lib/warp/warp.db?mode=rwc";

#[derive(Args, Debug)]
pub struct AdminArgs {
    /// SQLite database path or URL
    #[arg(long, env = "DATABASE_URL")]
    pub database_url: Option<String>,

    /// Optional server TOML config file (or use global --config / WARP_SERVER_CONFIG)
    #[arg(long = "server-config", env = "WARP_SERVER_CONFIG", hide = true)]
    pub server_config: Option<PathBuf>,

    #[command(subcommand)]
    pub command: AdminCommand,
}

#[derive(Subcommand, Debug)]
pub enum AdminCommand {
    /// Database schema management
    Db {
        #[command(subcommand)]
        command: DbCommand,
    },
    /// Generate cryptographic secrets or PQ token signing keys
    GenKey {
        /// Optional PQ token algorithm (hs512 or mldsa65) instead of control-plane secrets
        #[arg(long)]
        alg: Option<String>,
        /// Output path when generating a PQ token signing key
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Manage organization internal CAs (local SQLite)
    Ca {
        #[command(subcommand)]
        command: CaAdminCommand,
    },
    /// Validate a Warp server TOML config file and exit
    CheckConfig {
        /// Path to server TOML config file (defaults to global --config or WARP_SERVER_CONFIG)
        #[arg(long = "file", env = "WARP_SERVER_CONFIG")]
        file: Option<PathBuf>,
    },
    /// Offline PQ auth token bootstrap (local SQLite)
    #[command(hide = true)]
    Token {
        #[command(subcommand)]
        command: TokenAdminCommand,
    },
}

#[derive(Subcommand, Debug)]
pub enum DbCommand {
    /// Apply pending embedded SQLite migrations
    Migrate,
}

#[derive(Subcommand, Debug)]
pub enum TokenAdminCommand {
    /// Generate an HS512 or ML-DSA-65 signing key
    Keygen {
        #[arg(long, default_value = "hs512")]
        alg: String,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Mint a signed PQ JWT and record its jti in auth_tokens
    Create {
        #[arg(long)]
        sub: String,
        #[arg(long, default_value = "admin-cli")]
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
        #[arg(long)]
        issuer: Option<String>,
        #[arg(long)]
        key_file: Option<PathBuf>,
    },
    /// List recorded PQ auth tokens
    List {
        #[arg(long)]
        subject: Option<String>,
    },
    /// Revoke a token by jti (upserts a tombstone even for externally minted jtis)
    Revoke { jti: String },
}

#[derive(Debug, Serialize)]
pub struct GenKeyOutput {
    pub policy_key_base64: String,
    pub policy_pubkey_hex: String,
    pub service_secret_hex: String,
    pub audit_hmac_key_hex: String,
}

#[derive(Debug, Serialize)]
pub struct MigrateOutput {
    pub applied: Vec<String>,
    pub skipped: Vec<String>,
    pub total: usize,
}

#[derive(Debug, Serialize)]
pub struct ControlStats {
    pub organizations: i64,
    pub networks: i64,
    pub devices_total: i64,
    pub devices_online: i64,
    pub edges_total: i64,
    pub edges_healthy: i64,
    pub relays_total: i64,
    pub relays_healthy: i64,
    pub tunnels_total: i64,
    pub tunnels_active: i64,
    pub enrollment_tokens_active: i64,
    pub policies: i64,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct OrgSummary {
    pub id: String,
    pub name: String,
    pub slug: String,
    pub quick_enroll_enabled: bool,
    pub snapshot_version: i64,
    pub created_at: String,
}

#[derive(Debug, Serialize)]
pub struct NetworkSummary {
    pub id: Uuid,
    pub organization_id: String,
    pub name: String,
    pub cidr: String,
    pub mtu: i32,
    pub default_action: String,
    pub version: i64,
    pub created_at: String,
}

#[derive(sqlx::FromRow)]
pub(crate) struct NetworkRow {
    id: String,
    organization_id: String,
    name: String,
    cidr: String,
    mtu: i32,
    default_action: String,
    version: i64,
    created_at: String,
}

impl NetworkRow {
    pub(crate) fn into_summary(self) -> Result<NetworkSummary> {
        Ok(NetworkSummary {
            id: parse_uuid(&self.id)?,
            organization_id: self.organization_id,
            name: self.name,
            cidr: self.cidr,
            mtu: self.mtu,
            default_action: self.default_action,
            version: self.version,
            created_at: self.created_at,
        })
    }
}

#[derive(Debug, Serialize)]
pub struct EdgeSummary {
    pub id: Uuid,
    pub organization_id: String,
    pub name: String,
    pub kind: String,
    pub region: String,
    pub domain: String,
    pub public_ip: Option<String>,
    pub capacity_limit: i32,
    pub active_tunnels: i32,
    pub status: String,
    pub last_heartbeat_at: Option<String>,
    pub created_at: String,
}

#[derive(sqlx::FromRow)]
pub(crate) struct EdgeRow {
    id: String,
    organization_id: String,
    name: String,
    kind: String,
    region: String,
    domain: String,
    public_ip: Option<String>,
    capacity_limit: i32,
    active_tunnels: i32,
    status: String,
    last_heartbeat_at: Option<String>,
    created_at: String,
}

impl EdgeRow {
    pub(crate) fn into_summary(self) -> Result<EdgeSummary> {
        Ok(EdgeSummary {
            id: parse_uuid(&self.id)?,
            organization_id: self.organization_id,
            name: self.name,
            kind: self.kind,
            region: self.region,
            domain: self.domain,
            public_ip: self.public_ip,
            capacity_limit: self.capacity_limit,
            active_tunnels: self.active_tunnels,
            status: self.status,
            last_heartbeat_at: self.last_heartbeat_at,
            created_at: self.created_at,
        })
    }
}

#[derive(Debug, Serialize)]
pub struct RelaySummary {
    pub id: Uuid,
    pub organization_id: Option<String>,
    pub name: String,
    pub url: String,
    pub region: String,
    pub status: String,
    pub qad_enabled: bool,
    pub access_mode: String,
    pub last_heartbeat_at: Option<String>,
    pub created_at: String,
}

#[derive(sqlx::FromRow)]
pub(crate) struct RelayRow {
    id: String,
    organization_id: Option<String>,
    name: String,
    url: String,
    region: String,
    status: String,
    qad_enabled: bool,
    access_mode: String,
    last_heartbeat_at: Option<String>,
    created_at: String,
}

impl RelayRow {
    pub(crate) fn into_summary(self) -> Result<RelaySummary> {
        Ok(RelaySummary {
            id: parse_uuid(&self.id)?,
            organization_id: self.organization_id,
            name: self.name,
            url: self.url,
            region: self.region,
            status: self.status,
            qad_enabled: self.qad_enabled,
            access_mode: self.access_mode,
            last_heartbeat_at: self.last_heartbeat_at,
            created_at: self.created_at,
        })
    }
}

#[derive(Debug, Serialize)]
pub struct DeviceSummary {
    pub endpoint_id: String,
    pub organization_id: String,
    pub name: String,
    pub device_type: String,
    pub tenant_ipv6: String,
    pub public_ip: Option<String>,
    pub agent_connected: bool,
    pub last_seen: String,
    pub network_id: Option<Uuid>,
    pub assigned_ip: Option<String>,
    pub membership_status: Option<String>,
    pub tags: Vec<String>,
    pub labels: HashMap<String, String>,
    pub os: Option<String>,
    pub exit_node: bool,
    pub inactivity_ttl: Option<String>,
    pub send_consent: String,
}

#[derive(sqlx::FromRow)]
struct DeviceRow {
    endpoint_id: String,
    organization_id: String,
    name: String,
    device_type: String,
    tenant_ipv6: String,
    public_ip: Option<String>,
    agent_connected: bool,
    last_seen: String,
    network_id: Option<String>,
    assigned_ip: Option<String>,
    membership_status: Option<String>,
}

impl DeviceRow {
    fn into_summary(self) -> Result<DeviceSummary> {
        Ok(DeviceSummary {
            endpoint_id: self.endpoint_id,
            organization_id: self.organization_id,
            name: self.name,
            device_type: self.device_type,
            tenant_ipv6: self.tenant_ipv6,
            public_ip: self.public_ip,
            agent_connected: self.agent_connected,
            last_seen: self.last_seen,
            network_id: parse_opt_uuid(self.network_id)?,
            assigned_ip: self.assigned_ip,
            membership_status: self.membership_status,
            tags: Vec::new(),
            labels: HashMap::new(),
            os: None,
            exit_node: false,
            inactivity_ttl: None,
            send_consent: String::new(),
        })
    }
}

#[derive(Debug, Serialize)]
pub struct TunnelSummary {
    pub id: Uuid,
    pub organization_id: String,
    pub network_id: Uuid,
    pub endpoint_id: String,
    pub edge_id: Option<Uuid>,
    pub local_port: i32,
    pub protocol: String,
    pub subdomain: String,
    pub public_hostname: String,
    pub status: String,
    pub basic_auth_user: Option<String>,
    pub error_message: Option<String>,
    pub expires_at: Option<String>,
    pub created_at: String,
}

#[derive(sqlx::FromRow)]
pub(crate) struct TunnelRow {
    id: String,
    organization_id: String,
    network_id: String,
    endpoint_id: String,
    edge_id: Option<String>,
    local_port: i32,
    protocol: String,
    subdomain: String,
    public_hostname: String,
    status: String,
    basic_auth_user: Option<String>,
    error_message: Option<String>,
    expires_at: Option<String>,
    created_at: String,
}

impl TunnelRow {
    pub(crate) fn into_summary(self) -> Result<TunnelSummary> {
        Ok(TunnelSummary {
            id: parse_uuid(&self.id)?,
            organization_id: self.organization_id,
            network_id: parse_uuid(&self.network_id)?,
            endpoint_id: self.endpoint_id,
            edge_id: parse_opt_uuid(self.edge_id)?,
            local_port: self.local_port,
            protocol: self.protocol,
            subdomain: self.subdomain,
            public_hostname: self.public_hostname,
            status: self.status,
            basic_auth_user: self.basic_auth_user,
            error_message: self.error_message,
            expires_at: self.expires_at,
            created_at: self.created_at,
        })
    }
}

#[derive(Debug, Serialize)]
pub struct EnrollmentTokenSummary {
    pub token_hash: String,
    pub organization_id: String,
    pub network_id: Uuid,
    pub tags: Vec<String>,
    pub expires_at: String,
    pub used_at: Option<String>,
    pub created_at: String,
}

#[derive(sqlx::FromRow)]
struct EnrollmentTokenRow {
    token_hash: String,
    organization_id: String,
    network_id: String,
    tags: String,
    expires_at: String,
    used_at: Option<String>,
    created_at: String,
}

impl EnrollmentTokenRow {
    fn into_summary(self) -> Result<EnrollmentTokenSummary> {
        Ok(EnrollmentTokenSummary {
            token_hash: self.token_hash,
            organization_id: self.organization_id,
            network_id: parse_uuid(&self.network_id)?,
            tags: serde_json::from_str(&self.tags).unwrap_or_default(),
            expires_at: self.expires_at,
            used_at: self.used_at,
            created_at: self.created_at,
        })
    }
}

#[derive(Debug, Serialize)]
pub struct ControlSnapshot {
    pub stats: ControlStats,
    pub organizations: Vec<OrgSummary>,
    pub networks: Vec<NetworkSummary>,
    pub edges: Vec<EdgeSummary>,
    pub relays: Vec<RelaySummary>,
    pub devices: Vec<DeviceSummary>,
    pub tunnels: Vec<TunnelSummary>,
    pub tunnel_rules: Vec<TunnelRuleSummary>,
    pub serves: Vec<ServeSummary>,
    pub subnet_routes: Vec<SubnetRouteSummary>,
    pub hostname_routes: Vec<HostnameRouteSummary>,
    pub domains: Vec<DomainSummary>,
    pub internal_cas: Vec<InternalCaSummary>,
    pub ssh_sessions: Vec<SshSessionSummary>,
    pub ssh_policies: Vec<SshPolicySummary>,
    pub transfers: Vec<TransferSummary>,
    pub tags: Vec<TagDefinitionSummary>,
    pub node_groups: Vec<NodeGroupSummary>,
    pub posture_definitions: Vec<PostureDefinitionSummary>,
    pub posture_evaluations: Vec<PostureEvaluationSummary>,
    pub users: Vec<UserSummary>,
    pub roles: Vec<RoleSummary>,
    pub api_keys: Vec<ApiKeySummary>,
    pub audit_logs: Vec<AuditLogSummary>,
    pub enrollment_tokens: Vec<EnrollmentTokenSummary>,
    pub policies: Vec<PolicyRuleSummary>,
    pub ops: OpsSnapshotSummary,
}

#[derive(Debug, Serialize)]
pub struct IssuedToken {
    pub id: Uuid,
    pub token: String,
    pub token_hash: String,
    pub expires_at: String,
}

pub async fn run(args: AdminArgs, global: &GlobalArgs) -> Result<()> {
    let server_config_path = global.config.clone().or_else(|| args.server_config.clone());
    match args.command {
        AdminCommand::GenKey { alg, out } => {
            if let Some(a) = alg {
                return run_token_keygen(&a, out.as_deref(), global);
            }
            let keys = generate_keys();
            emit_output(global, &keys, |fmt| {
                print_kv(
                    &[
                        ("WARP_POLICY_KEY", keys.policy_key_base64.clone()),
                        ("WARP_POLICY_PUBKEY", keys.policy_pubkey_hex.clone()),
                        ("WARP_SERVICE_SECRET", keys.service_secret_hex.clone()),
                        ("WARP_AUDIT_HMAC_KEY", keys.audit_hmac_key_hex.clone()),
                    ],
                    fmt,
                );
            })?;
            return Ok(());
        }
        AdminCommand::CheckConfig { file } => {
            let path = global
                .config
                .clone()
                .or(file)
                .or(server_config_path)
                .ok_or_else(|| anyhow::anyhow!("config path required; pass --config <path>"))?;
            let _ = ServerFileConfig::load(&path)?;
            let out = serde_json::json!({ "ok": true, "config": path.display().to_string() });
            emit_output(global, &out, |fmt| {
                print_kv(&[("Config", format!("ok ({})", path.display()))], fmt);
            })?;
            return Ok(());
        }
        AdminCommand::Token {
            command: TokenAdminCommand::Keygen { alg, out },
        } => {
            return run_token_keygen(&alg, out.as_deref(), global);
        }
        other => {
            let database_url = args
                .database_url
                .unwrap_or_else(|| DEFAULT_DATABASE_URL.to_string());
            let pool = connect_url(&database_url)
                .await
                .context("connect to SQLite")?;
            match other {
                AdminCommand::Db {
                    command: DbCommand::Migrate,
                } => {
                    let out = run_migrations(&pool).await?;
                    emit_output(global, &out, |fmt| {
                        print_kv(
                            &[
                                ("Applied", out.applied.len().to_string()),
                                ("Skipped", out.skipped.len().to_string()),
                                ("Total", out.total.to_string()),
                            ],
                            fmt,
                        );
                    })?;
                }
                AdminCommand::Ca { command } => {
                    let out = extended::rotate_internal_ca(&pool, &command).await?;
                    emit_output(global, &out, |fmt| {
                        print_kv(
                            &[
                                ("CA ID", out.id.to_string()),
                                ("Common Name", out.common_name.clone()),
                                ("Fingerprint", out.fingerprint.clone()),
                                ("Not After", out.not_after.clone()),
                            ],
                            fmt,
                        );
                    })?;
                }
                AdminCommand::Token { command } => {
                    run_auth_token(&pool, command, server_config_path.as_deref(), global).await?
                }
                AdminCommand::GenKey { .. } | AdminCommand::CheckConfig { .. } => unreachable!(),
            }
        }
    }
    Ok(())
}

pub(crate) async fn build_snapshot(pool: &SqlitePool) -> Result<ControlSnapshot> {
    let mut devices = list_devices(pool, None).await?;
    extended::enrich_devices(pool, &mut devices).await?;
    Ok(ControlSnapshot {
        stats: query_stats(pool).await?,
        organizations: list_orgs(pool).await?,
        networks: list_networks(pool, None).await?,
        edges: list_edges(pool, None).await?,
        relays: list_relays(pool, None).await?,
        devices,
        tunnels: list_tunnels(pool, None, false).await?,
        tunnel_rules: extended::list_tunnel_rules(pool).await?,
        serves: extended::list_serves(pool).await?,
        subnet_routes: extended::list_subnet_routes(pool).await?,
        hostname_routes: extended::list_hostname_routes(pool).await?,
        domains: extended::list_domains(pool).await?,
        internal_cas: extended::list_internal_cas(pool).await?,
        ssh_sessions: extended::list_ssh_sessions(pool).await?,
        ssh_policies: extended::list_ssh_policies(pool).await?,
        transfers: extended::list_transfers(pool).await?,
        tags: extended::list_tags(pool).await?,
        node_groups: extended::list_node_groups(pool).await?,
        posture_definitions: extended::list_posture_definitions(pool).await?,
        posture_evaluations: extended::list_posture_evaluations(pool).await?,
        users: extended::list_users(pool).await?,
        roles: extended::list_roles(pool).await?,
        api_keys: extended::list_api_keys(pool).await?,
        audit_logs: extended::list_audit_logs(pool).await?,
        enrollment_tokens: list_tokens(pool, None).await?,
        policies: extended::list_policies(pool).await?,
        ops: extended::query_ops_summary(pool).await?,
    })
}

pub fn generate_keys() -> GenKeyOutput {
    let mut rng = rand::rng();
    let mut policy_bytes = [0u8; 32];
    let mut service_bytes = [0u8; 32];
    let mut audit_bytes = [0u8; 32];
    rng.fill(&mut policy_bytes);
    rng.fill(&mut service_bytes);
    rng.fill(&mut audit_bytes);

    let signing = SigningKey::from_bytes(&policy_bytes);
    GenKeyOutput {
        policy_key_base64: base64::engine::general_purpose::STANDARD.encode(policy_bytes),
        policy_pubkey_hex: hex::encode(signing.verifying_key().to_bytes()),
        service_secret_hex: hex::encode(service_bytes),
        audit_hmac_key_hex: hex::encode(audit_bytes),
    }
}

pub(crate) fn generate_secret_token(prefix: &str) -> String {
    let mut bytes = [0u8; 24];
    rand::rng().fill(&mut bytes);
    format!(
        "{prefix}_{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    )
}

pub(crate) fn parse_uuid(raw: &str) -> Result<Uuid> {
    Uuid::parse_str(raw).with_context(|| format!("invalid uuid in database: {raw}"))
}

pub(crate) fn parse_opt_uuid(raw: Option<String>) -> Result<Option<Uuid>> {
    raw.map(|s| parse_uuid(&s)).transpose()
}

pub(crate) async fn ensure_system_user(pool: &SqlitePool) -> Result<()> {
    sqlx::query(
        r#"INSERT INTO "user" (id, name, email, email_verified, role)
           VALUES ($1, 'Warp System', 'system@warp.local', 1, 'admin')
           ON CONFLICT (id) DO NOTHING"#,
    )
    .bind(SYSTEM_USER_ID)
    .execute(pool)
    .await
    .context("ensure system user")?;
    Ok(())
}

pub(crate) async fn resolve_org_id(pool: &SqlitePool, org: &str) -> Result<String> {
    let found: Option<(String,)> = sqlx::query_as(
        "SELECT id FROM organization WHERE (id = $1 OR slug = $1) AND deleted_at IS NULL LIMIT 1",
    )
    .bind(org)
    .fetch_optional(pool)
    .await?;
    found
        .map(|(id,)| id)
        .ok_or_else(|| anyhow::anyhow!("organization not found: {org}"))
}

pub async fn run_migrations(pool: &SqlitePool) -> Result<MigrateOutput> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS _warp_migrations (
             name TEXT PRIMARY KEY,
             applied_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
         )",
    )
    .execute(pool)
    .await
    .context("create _warp_migrations table")?;

    let applied_rows: Vec<(String,)> =
        sqlx::query_as("SELECT name FROM _warp_migrations ORDER BY name")
            .fetch_all(pool)
            .await?;
    let already: std::collections::HashSet<String> =
        applied_rows.into_iter().map(|(n,)| n).collect();

    let mut applied = Vec::new();
    let mut skipped = Vec::new();
    for (name, sql) in MIGRATIONS {
        if already.contains(*name) {
            skipped.push((*name).to_string());
            continue;
        }
        let mut tx = pool.begin().await?;
        sqlx::raw_sql(*sql)
            .execute(&mut *tx)
            .await
            .with_context(|| format!("apply migration {name}"))?;
        sqlx::query("INSERT INTO _warp_migrations (name) VALUES ($1)")
            .bind(name)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        applied.push((*name).to_string());
    }

    Ok(MigrateOutput {
        applied,
        skipped,
        total: MIGRATIONS.len(),
    })
}

pub(crate) async fn query_stats(pool: &SqlitePool) -> Result<ControlStats> {
    let now = now_rfc3339();
    let organizations: (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM organization WHERE deleted_at IS NULL")
            .fetch_one(pool)
            .await?;
    let networks: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM networks")
        .fetch_one(pool)
        .await?;
    let devices: (i64, i64) = sqlx::query_as(
        "SELECT COUNT(*), COALESCE(SUM(CASE WHEN agent_connected != 0 THEN 1 ELSE 0 END), 0) FROM devices",
    )
    .fetch_one(pool)
    .await?;
    let edges: (i64, i64) = sqlx::query_as(
        "SELECT COUNT(*), COALESCE(SUM(CASE WHEN status = 'healthy' THEN 1 ELSE 0 END), 0) FROM edges",
    )
    .fetch_one(pool)
    .await?;
    let relays: (i64, i64) = sqlx::query_as(
        "SELECT COUNT(*), COALESCE(SUM(CASE WHEN status = 'healthy' THEN 1 ELSE 0 END), 0) FROM relays",
    )
    .fetch_one(pool)
    .await?;
    let tunnels: (i64, i64) = sqlx::query_as(
        "SELECT COUNT(*), COALESCE(SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END), 0) FROM tunnels",
    )
    .fetch_one(pool)
    .await?;
    let enrollment_tokens_active: (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM enrollment_tokens WHERE used_at IS NULL AND expires_at > $1",
    )
    .bind(&now)
    .fetch_one(pool)
    .await?;
    let policies: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM policies")
        .fetch_one(pool)
        .await?;

    Ok(ControlStats {
        organizations: organizations.0,
        networks: networks.0,
        devices_total: devices.0,
        devices_online: devices.1,
        edges_total: edges.0,
        edges_healthy: edges.1,
        relays_total: relays.0,
        relays_healthy: relays.1,
        tunnels_total: tunnels.0,
        tunnels_active: tunnels.1,
        enrollment_tokens_active: enrollment_tokens_active.0,
        policies: policies.0,
    })
}

pub(crate) async fn list_orgs(pool: &SqlitePool) -> Result<Vec<OrgSummary>> {
    Ok(sqlx::query_as(
        "SELECT id, name, slug, quick_enroll_enabled, snapshot_version, created_at \
         FROM organization WHERE deleted_at IS NULL ORDER BY created_at ASC",
    )
    .fetch_all(pool)
    .await?)
}

pub(crate) async fn list_networks(
    pool: &SqlitePool,
    org_id: Option<&str>,
) -> Result<Vec<NetworkSummary>> {
    let sql = if org_id.is_some() {
        "SELECT id, organization_id, name, cidr, mtu, default_action, version, created_at \
         FROM networks WHERE organization_id = $1 ORDER BY created_at ASC"
    } else {
        "SELECT id, organization_id, name, cidr, mtu, default_action, version, created_at \
         FROM networks ORDER BY created_at ASC"
    };
    let mut q = sqlx::query_as::<_, NetworkRow>(sql);
    if let Some(id) = org_id {
        q = q.bind(id);
    }
    q.fetch_all(pool)
        .await?
        .into_iter()
        .map(NetworkRow::into_summary)
        .collect()
}

pub(crate) async fn list_edges(
    pool: &SqlitePool,
    org_id: Option<&str>,
) -> Result<Vec<EdgeSummary>> {
    let sql = if org_id.is_some() {
        "SELECT id, organization_id, name, kind, region, domain, public_ip, \
                capacity_limit, active_tunnels, status, last_heartbeat_at, created_at \
         FROM edges WHERE organization_id = $1 ORDER BY created_at ASC"
    } else {
        "SELECT id, organization_id, name, kind, region, domain, public_ip, \
                capacity_limit, active_tunnels, status, last_heartbeat_at, created_at \
         FROM edges ORDER BY created_at ASC"
    };
    let mut q = sqlx::query_as::<_, EdgeRow>(sql);
    if let Some(id) = org_id {
        q = q.bind(id);
    }
    q.fetch_all(pool)
        .await?
        .into_iter()
        .map(EdgeRow::into_summary)
        .collect()
}

pub(crate) async fn list_relays(
    pool: &SqlitePool,
    org_id: Option<&str>,
) -> Result<Vec<RelaySummary>> {
    let sql = if org_id.is_some() {
        "SELECT id, organization_id, name, url, region, status, qad_enabled, access_mode, \
                last_heartbeat_at, created_at \
         FROM relays WHERE organization_id = $1 ORDER BY created_at ASC"
    } else {
        "SELECT id, organization_id, name, url, region, status, qad_enabled, access_mode, \
                last_heartbeat_at, created_at \
         FROM relays ORDER BY created_at ASC"
    };
    let mut q = sqlx::query_as::<_, RelayRow>(sql);
    if let Some(id) = org_id {
        q = q.bind(id);
    }
    q.fetch_all(pool)
        .await?
        .into_iter()
        .map(RelayRow::into_summary)
        .collect()
}

pub(crate) async fn list_devices(
    pool: &SqlitePool,
    org_id: Option<&str>,
) -> Result<Vec<DeviceSummary>> {
    let sql = if org_id.is_some() {
        "SELECT d.endpoint_id, d.organization_id, d.name, d.type AS device_type, \
                d.tenant_ipv6, d.public_ip, d.agent_connected, d.last_seen, \
                nm.network_id, nm.assigned_ip, nm.status AS membership_status \
         FROM devices d \
         LEFT JOIN network_memberships nm ON nm.endpoint_id = d.endpoint_id \
         WHERE d.organization_id = $1 ORDER BY d.last_seen DESC"
    } else {
        "SELECT d.endpoint_id, d.organization_id, d.name, d.type AS device_type, \
                d.tenant_ipv6, d.public_ip, d.agent_connected, d.last_seen, \
                nm.network_id, nm.assigned_ip, nm.status AS membership_status \
         FROM devices d \
         LEFT JOIN network_memberships nm ON nm.endpoint_id = d.endpoint_id \
         ORDER BY d.last_seen DESC"
    };
    let mut q = sqlx::query_as::<_, DeviceRow>(sql);
    if let Some(id) = org_id {
        q = q.bind(id);
    }
    q.fetch_all(pool)
        .await?
        .into_iter()
        .map(DeviceRow::into_summary)
        .collect()
}

pub(crate) async fn list_tunnels(
    pool: &SqlitePool,
    org_id: Option<&str>,
    active_only: bool,
) -> Result<Vec<TunnelSummary>> {
    let sql = match (org_id.is_some(), active_only) {
        (true, true) => {
            "SELECT id, organization_id, network_id, endpoint_id, edge_id, local_port, protocol, \
                    subdomain, public_hostname, status, basic_auth_user, error_message, \
                    expires_at, created_at \
             FROM tunnels WHERE organization_id = $1 AND status = 'active' ORDER BY created_at DESC"
        }
        (true, false) => {
            "SELECT id, organization_id, network_id, endpoint_id, edge_id, local_port, protocol, \
                    subdomain, public_hostname, status, basic_auth_user, error_message, \
                    expires_at, created_at \
             FROM tunnels WHERE organization_id = $1 ORDER BY created_at DESC"
        }
        (false, true) => {
            "SELECT id, organization_id, network_id, endpoint_id, edge_id, local_port, protocol, \
                    subdomain, public_hostname, status, basic_auth_user, error_message, \
                    expires_at, created_at \
             FROM tunnels WHERE status = 'active' ORDER BY created_at DESC"
        }
        (false, false) => {
            "SELECT id, organization_id, network_id, endpoint_id, edge_id, local_port, protocol, \
                    subdomain, public_hostname, status, basic_auth_user, error_message, \
                    expires_at, created_at \
             FROM tunnels ORDER BY created_at DESC"
        }
    };
    let mut q = sqlx::query_as::<_, TunnelRow>(sql);
    if let Some(id) = org_id {
        q = q.bind(id);
    }
    q.fetch_all(pool)
        .await?
        .into_iter()
        .map(TunnelRow::into_summary)
        .collect()
}

pub(crate) async fn list_tokens(
    pool: &SqlitePool,
    network_id: Option<Uuid>,
) -> Result<Vec<EnrollmentTokenSummary>> {
    let sql = if network_id.is_some() {
        "SELECT token_hash, organization_id, network_id, tags, expires_at, used_at, created_at \
         FROM enrollment_tokens WHERE network_id = $1 ORDER BY created_at DESC"
    } else {
        "SELECT token_hash, organization_id, network_id, tags, expires_at, used_at, created_at \
         FROM enrollment_tokens ORDER BY created_at DESC"
    };
    let mut q = sqlx::query_as::<_, EnrollmentTokenRow>(sql);
    if let Some(id) = network_id {
        q = q.bind(id.to_string());
    }
    q.fetch_all(pool)
        .await?
        .into_iter()
        .map(EnrollmentTokenRow::into_summary)
        .collect()
}

pub(crate) async fn issue_edge_token(
    pool: &SqlitePool,
    org_id: &str,
    edge_id: Uuid,
    ttl_minutes: i64,
) -> Result<IssuedToken> {
    let raw = generate_secret_token("we");
    let token_hash = hash_token(&raw);
    let expires_at = offset_rfc3339(ttl_minutes * 60);
    sqlx::query(
        "INSERT INTO edge_registration_tokens (token_hash, organization_id, edge_id, created_by, expires_at) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(&token_hash)
    .bind(org_id)
    .bind(edge_id.to_string())
    .bind(SYSTEM_USER_ID)
    .bind(&expires_at)
    .execute(pool)
    .await?;
    Ok(IssuedToken {
        id: edge_id,
        token: raw,
        token_hash,
        expires_at,
    })
}

pub(crate) async fn issue_relay_token(
    pool: &SqlitePool,
    org_id: Option<&str>,
    relay_id: Uuid,
    ttl_minutes: i64,
) -> Result<IssuedToken> {
    let raw = generate_secret_token("wr");
    let token_hash = hash_token(&raw);
    let expires_at = offset_rfc3339(ttl_minutes * 60);
    sqlx::query(
        "INSERT INTO relay_registration_tokens (token_hash, organization_id, relay_id, created_by, expires_at) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(&token_hash)
    .bind(org_id)
    .bind(relay_id.to_string())
    .bind(SYSTEM_USER_ID)
    .bind(&expires_at)
    .execute(pool)
    .await?;
    Ok(IssuedToken {
        id: relay_id,
        token: raw,
        token_hash,
        expires_at,
    })
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct AuthTokenRow {
    pub jti: String,
    pub name: String,
    pub subject: String,
    pub expires_at: i64,
    pub revoked: i64,
    pub created_at: i64,
}

fn run_token_keygen(alg: &str, out: Option<&std::path::Path>, global: &GlobalArgs) -> Result<()> {
    match alg.to_ascii_lowercase().as_str() {
        "hs512" => {
            let secret = generate_hs512_key_b64();
            if let Some(path) = out {
                if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                    std::fs::create_dir_all(parent)?;
                }
                write_private_file_atomic(path, format!("{secret}\n").as_bytes())?;
                let payload = serde_json::json!({
                    "alg": "HS512",
                    "out": path.display().to_string(),
                });
                emit_output(global, &payload, |fmt| {
                    print_kv(
                        &[
                            ("Alg", "HS512".into()),
                            ("File", path.display().to_string()),
                        ],
                        fmt,
                    );
                })?;
            } else {
                let payload = serde_json::json!({
                    "alg": "HS512",
                    "secret": secret,
                });
                emit_output(global, &payload, |fmt| {
                    print_kv(&[("Alg", "HS512".into()), ("Secret", secret.clone())], fmt);
                })?;
            }
            Ok(())
        }
        "mldsa65" | "ml-dsa-65" => {
            let (seed_b64, pubkey_b64) = generate_mldsa65_keypair_b64();
            if let Some(path) = out {
                if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                    std::fs::create_dir_all(parent)?;
                }
                let pub_path = PathBuf::from(format!("{}.pub", path.display()));
                write_private_file_atomic(path, format!("{seed_b64}\n").as_bytes())?;
                std::fs::write(&pub_path, format!("{pubkey_b64}\n"))
                    .with_context(|| format!("write {}", pub_path.display()))?;
                let payload = serde_json::json!({
                    "alg": "ML-DSA-65",
                    "secret_file": path.display().to_string(),
                    "pubkey_file": pub_path.display().to_string(),
                });
                emit_output(global, &payload, |fmt| {
                    print_kv(
                        &[
                            ("Alg", "ML-DSA-65".into()),
                            ("Secret File", path.display().to_string()),
                            ("Pubkey File", pub_path.display().to_string()),
                        ],
                        fmt,
                    );
                })?;
            } else {
                let payload = serde_json::json!({
                    "alg": "ML-DSA-65",
                    "secret": seed_b64,
                    "pubkey": pubkey_b64,
                });
                emit_output(global, &payload, |fmt| {
                    print_kv(
                        &[
                            ("Alg", "ML-DSA-65".into()),
                            ("Secret", seed_b64.clone()),
                            ("Pubkey", pubkey_b64.clone()),
                        ],
                        fmt,
                    );
                })?;
            }
            Ok(())
        }
        other => bail!("unsupported algorithm {other:?} (expected hs512 or mldsa65)"),
    }
}

pub(crate) fn parse_ttl_secs(raw: &str) -> Result<i64> {
    let trimmed = raw.trim();
    if let Some(v) = trimmed.strip_suffix('d') {
        return v
            .parse::<i64>()
            .context("invalid ttl days")?
            .checked_mul(86_400)
            .context("ttl days overflow");
    }
    if let Some(v) = trimmed.strip_suffix('h') {
        return v
            .parse::<i64>()
            .context("invalid ttl hours")?
            .checked_mul(3_600)
            .context("ttl hours overflow");
    }
    if let Some(v) = trimmed.strip_suffix('m') {
        return v
            .parse::<i64>()
            .context("invalid ttl minutes")?
            .checked_mul(60)
            .context("ttl minutes overflow");
    }
    if let Some(v) = trimmed.strip_suffix('s') {
        return v.parse::<i64>().context("invalid ttl seconds");
    }
    trimmed.parse::<i64>().context("invalid ttl seconds")
}

pub fn parse_resource_grant(spec: &str) -> Result<(String, ReadWriteAdmin)> {
    let (pattern, perms_str) = match spec.split_once(':') {
        Some((pat, p)) => (pat.trim(), p.trim()),
        None => (spec.trim(), "read"),
    };
    if pattern.is_empty() {
        bail!("empty resource pattern in {spec:?}");
    }
    let mut perms = ReadWriteAdmin::default();
    for tok in perms_str.split(',') {
        match tok.trim().to_ascii_lowercase().as_str() {
            "read" | "r" => perms.read = true,
            "write" | "w" => perms.write = true,
            "admin" | "a" => perms.admin = true,
            "rw" => {
                perms.read = true;
                perms.write = true;
            }
            "*" | "all" => {
                perms.read = true;
                perms.write = true;
                perms.admin = true;
            }
            other => bail!("unknown permission {other:?} in {spec:?}"),
        }
    }
    Ok((pattern.to_string(), perms))
}

async fn run_auth_token(
    pool: &SqlitePool,
    command: TokenAdminCommand,
    config_path: Option<&std::path::Path>,
    global: &GlobalArgs,
) -> Result<()> {
    match command {
        TokenAdminCommand::Keygen { .. } => unreachable!(),
        TokenAdminCommand::Create {
            sub,
            name,
            alg,
            ttl,
            admin,
            orgs,
            networks,
            audiences,
            issuer,
            key_file,
        } => {
            let file_cfg = match config_path {
                Some(p) => ServerFileConfig::load(p)?,
                None => ServerFileConfig::default(),
            };
            let chosen_alg = match alg.as_deref() {
                Some(raw) => match raw.parse::<TokenAlg>()? {
                    TokenAlg::Hs256 => bail!("HS256 is verify-only"),
                    other => Some(other),
                },
                None => None,
            };

            let mut hs512 = None;
            let mut mldsa65_sk = None;
            if let Some(path) = key_file.as_deref() {
                match chosen_alg.unwrap_or(TokenAlg::Hs512) {
                    TokenAlg::Hs512 => {
                        hs512 = Some(load_hmac_key_file(path, HS512_MIN_KEY_LEN)?);
                    }
                    TokenAlg::MlDsa65 => {
                        mldsa65_sk = Some(load_mldsa65_secret_file(path)?);
                    }
                    TokenAlg::Hs256 => bail!("HS256 is verify-only"),
                }
            } else {
                let hs512_file = file_cfg
                    .auth
                    .token
                    .as_ref()
                    .and_then(|t| t.hs512_secret_file.clone())
                    .or_else(|| {
                        std::env::var_os("WARP_TOKEN_HS512_SECRET_FILE").map(PathBuf::from)
                    });
                let mldsa_file = file_cfg
                    .auth
                    .token
                    .as_ref()
                    .and_then(|t| t.mldsa65_secret_file.clone())
                    .or_else(|| {
                        std::env::var_os("WARP_TOKEN_MLDSA65_SECRET_FILE").map(PathBuf::from)
                    });
                if let Some(p) = hs512_file {
                    hs512 = Some(load_hmac_key_file(&p, HS512_MIN_KEY_LEN)?);
                }
                if let Some(p) = mldsa_file {
                    mldsa65_sk = Some(load_mldsa65_secret_file(&p)?);
                }
            }

            let ttl_secs = parse_ttl_secs(&ttl)?;
            if ttl_secs <= 0 {
                bail!("ttl must be positive");
            }

            let mut org_map: BTreeMap<String, ReadWriteAdmin> = BTreeMap::new();
            for item in &orgs {
                let (pat, p) = parse_resource_grant(item)?;
                org_map.entry(pat).or_default().merge_or(&p);
            }
            let mut net_map: BTreeMap<String, ReadWriteAdmin> = BTreeMap::new();
            for item in &networks {
                let (pat, p) = parse_resource_grant(item)?;
                net_map.entry(pat).or_default().merge_or(&p);
            }
            let warp_perms = if org_map.is_empty() && net_map.is_empty() {
                None
            } else {
                Some(WarpAccess {
                    orgs: org_map,
                    networks: net_map,
                })
            };

            let resolved_issuer = issuer
                .or_else(|| file_cfg.auth.token.as_ref().and_then(|t| t.issuer.clone()))
                .or_else(|| {
                    std::env::var("WARP_TOKEN_ISSUER")
                        .ok()
                        .filter(|s| !s.is_empty())
                });
            let default_aud = file_cfg
                .auth
                .token
                .as_ref()
                .and_then(|t| t.audience.clone())
                .or_else(|| {
                    std::env::var("WARP_TOKEN_AUDIENCE")
                        .ok()
                        .filter(|s| !s.is_empty())
                })
                .unwrap_or_else(|| "warp".to_string());

            let verifier = TokenVerifier::from_materials(
                hs512,
                mldsa65_sk,
                None,
                None,
                resolved_issuer,
                Some(default_aud),
            )?;
            let perms_json = serde_json::to_string(&warp_perms.clone().unwrap_or_default())
                .context("serialize token permissions")?;
            let servworks = ServworksClaims {
                admin,
                warp: warp_perms,
                ..Default::default()
            };
            let (token, claims, sign_alg) = verifier
                .issue(
                    sub.clone(),
                    Duration::from_secs(ttl_secs as u64),
                    audiences,
                    servworks,
                    chosen_alg,
                )
                .context(
                    "no signing key configured; pass --config, --key-file, or WARP_TOKEN_*_SECRET_FILE",
                )?;

            sqlx::query(
                "INSERT INTO auth_tokens \
                 (jti, name, subject, expires_at, revoked, created_at, parent_jti, admin, permissions_json) \
                 VALUES ($1, $2, $3, $4, 0, $5, NULL, $6, $7)",
            )
            .bind(&claims.jti)
            .bind(&name)
            .bind(&sub)
            .bind(claims.exp as i64)
            .bind(claims.iat as i64)
            .bind(i64::from(admin))
            .bind(&perms_json)
            .execute(pool)
            .await
            .context("insert auth_tokens row (run `warp admin db migrate` first)")?;

            let out = serde_json::json!({
                "token": token,
                "jti": claims.jti,
                "sub": sub,
                "name": name,
                "alg": sign_alg.as_str(),
                "expires_at": claims.exp,
            });
            emit_output(global, &out, |fmt| {
                print_kv(
                    &[
                        ("Token", token.clone()),
                        ("JTI", claims.jti.clone()),
                        ("Subject", sub.clone()),
                        ("Alg", sign_alg.as_str().into()),
                        ("Expires", claims.exp.to_string()),
                    ],
                    fmt,
                );
            })?;
        }
        TokenAdminCommand::List { subject } => {
            let rows: Vec<AuthTokenRow> = match subject {
                Some(sub) => {
                    sqlx::query_as(
                        "SELECT jti, name, subject, expires_at, revoked, created_at \
                         FROM auth_tokens WHERE subject = $1 ORDER BY created_at DESC",
                    )
                    .bind(sub)
                    .fetch_all(pool)
                    .await?
                }
                None => {
                    sqlx::query_as(
                        "SELECT jti, name, subject, expires_at, revoked, created_at \
                         FROM auth_tokens ORDER BY created_at DESC",
                    )
                    .fetch_all(pool)
                    .await?
                }
            };
            emit_output(global, &rows, |fmt| {
                let mut t = Table::new(&["JTI", "SUBJECT", "NAME", "EXPIRES", "STATUS"]);
                for r in &rows {
                    let status = if r.revoked != 0 { "revoked" } else { "active" };
                    t.row([
                        r.jti.as_str(),
                        r.subject.as_str(),
                        r.name.as_str(),
                        &r.expires_at.to_string(),
                        status,
                    ]);
                }
                t.print(fmt);
            })?;
        }
        TokenAdminCommand::Revoke { jti } => {
            let now = Timestamp::now().as_second();
            sqlx::query(
                "INSERT INTO auth_tokens (jti, name, subject, expires_at, revoked, created_at) \
                 VALUES ($1, 'revoked-tombstone', '', 0, 1, $2) \
                 ON CONFLICT(jti) DO UPDATE SET revoked = 1",
            )
            .bind(&jti)
            .bind(now)
            .execute(pool)
            .await?;
            let out = serde_json::json!({ "jti": jti, "revoked": true });
            emit_output(global, &out, |fmt| {
                print_kv(&[("Revoked", jti.clone())], fmt);
            })?;
        }
    }
    Ok(())
}

pub(crate) fn validate_enroll_token_hash_prefix(token_hash: &str) -> Result<()> {
    if !(8..=64).contains(&token_hash.len()) || !token_hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("token_hash must be 8..=64 ASCII hexadecimal characters");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_migrations_are_ordered_and_clean() {
        assert!(!MIGRATIONS.is_empty());
        for (name, sql) in MIGRATIONS {
            assert!(!sql.trim().is_empty(), "migration {name} is empty");
            assert!(
                !sql.contains("--> statement-breakpoint"),
                "migration {name} still contains drizzle breakpoint"
            );
        }
        let names: Vec<&str> = MIGRATIONS.iter().map(|(n, _)| *n).collect();
        let mut sorted = names.clone();
        sorted.sort();
        assert_eq!(names, sorted);
    }

    #[tokio::test]
    async fn migrations_apply_cleanly_to_in_memory_sqlite() {
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .expect("connect in-memory sqlite");
        let first = run_migrations(&pool).await.expect("apply migrations");
        assert_eq!(first.applied.len(), MIGRATIONS.len());
        assert!(first.skipped.is_empty());

        let second = run_migrations(&pool)
            .await
            .expect("re-run migrations idempotently");
        assert!(second.applied.is_empty());
        assert_eq!(second.skipped.len(), MIGRATIONS.len());
    }

    #[test]
    fn generate_keys_produces_valid_ed25519_and_secrets() {
        let keys = generate_keys();
        let raw = base64::engine::general_purpose::STANDARD
            .decode(&keys.policy_key_base64)
            .expect("base64 policy key");
        assert_eq!(raw.len(), 32);
        assert_eq!(keys.policy_pubkey_hex.len(), 64);
        assert_eq!(keys.service_secret_hex.len(), 64);
        assert_eq!(keys.audit_hmac_key_hex.len(), 64);
    }

    #[test]
    fn secret_tokens_hash_consistently() {
        let token = generate_secret_token("we");
        assert!(token.starts_with("we_"));
        let h = hash_token(&token);
        assert_eq!(h.len(), 64);
        assert_eq!(h, hash_token(&token));
    }

    #[test]
    fn parse_ttl_secs_rejects_overflow() {
        assert_eq!(parse_ttl_secs("2d").unwrap(), 2 * 86_400);
        assert_eq!(parse_ttl_secs("3h").unwrap(), 3 * 3_600);
        assert_eq!(parse_ttl_secs("5m").unwrap(), 300);
        assert!(parse_ttl_secs("9999999999999999d").is_err());
        assert!(parse_ttl_secs("99999999999999999h").is_err());
    }

    #[test]
    fn enroll_token_hash_prefix_validation() {
        assert!(validate_enroll_token_hash_prefix("abcdef01").is_ok());
        assert!(validate_enroll_token_hash_prefix(&"a".repeat(64)).is_ok());
        assert!(validate_enroll_token_hash_prefix("abc").is_err());
        assert!(validate_enroll_token_hash_prefix("abcdef01%").is_err());
        assert!(validate_enroll_token_hash_prefix("abcdef01_").is_err());
        assert!(validate_enroll_token_hash_prefix(&"a".repeat(65)).is_err());
    }
}
