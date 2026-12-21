use std::collections::HashMap;
use std::time::Duration;

use axum::Json;
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::server::admin::{
    self, AuthTokenRow, EdgeRow, NetworkRow, OrgSummary, RelayRow, TunnelRow,
    extended::{
        self, ApiKeyRow, DomainRow, HostnameRouteRow, NodeGroupSummary, PolicyRuleSummary,
        PostureDefinitionSummary, RoleSummary, ServeSummary, SshPolicySummary, SubnetRouteRow,
        TagDefinitionSummary, TunnelRuleSummary, UserSummary,
    },
};
use crate::server::control::db::{begin_write, now_rfc3339, offset_rfc3339};
use crate::server::control::http::json_error;
use crate::server::control::jwt::{ServworksClaims, TokenAlg, WarpAccess, unix_now};
use crate::server::control::state::SharedState;
use crate::server::control::token_hash::hash_token;
use crate::server::control::user_auth::{
    DEFAULT_MINTED_TOKEN_TTL_SECS, PeerIp, PeerTransport, SERVICE_NAME, UserIdentity,
    is_jti_revoked_chain, require_user_with_transport, require_warp_access, resolve_device_scope,
    resolve_network_candidates, resolve_org_candidates, upsert_revocation_tombstone,
};
use crate::server::policy_engine::{self, Format as PolicyFormat, PolicyDocument};

pub fn router() -> Router<SharedState> {
    Router::new()
        .route("/api/v1/schema", get(schema_handler))
        .route("/api/v1/tokens", get(list_tokens).post(create_token))
        .route("/api/v1/tokens/{jti}", get(get_token).delete(revoke_token))
        .route("/api/v1/tokens/{jti}/rotate", post(rotate_token))
        .route("/api/v1/admin/tokens", get(list_tokens).post(create_token))
        .route(
            "/api/v1/admin/tokens/{jti}",
            get(get_token).delete(revoke_token),
        )
        .route("/api/v1/admin/tokens/{jti}/rotate", post(rotate_token))
        .route("/api/v1/admin/stats", get(stats_handler))
        .route("/api/v1/admin/snapshot", get(snapshot_handler))
        .route("/api/v1/admin/orgs", get(list_orgs).post(create_org))
        .route("/api/v1/admin/orgs/{org}", delete(delete_org))
        .route(
            "/api/v1/admin/networks",
            get(list_networks).post(create_network),
        )
        .route("/api/v1/admin/networks/{id}", delete(delete_network))
        .route(
            "/api/v1/admin/networks/{id}/validate",
            post(validate_network),
        )
        .route(
            "/api/v1/admin/domains",
            get(list_domains).post(create_domain),
        )
        .route("/api/v1/admin/domains/{id}", delete(delete_domain))
        .route("/api/v1/admin/users", get(list_users).post(invite_user))
        .route("/api/v1/admin/users/{id}/role", patch(set_user_role))
        .route("/api/v1/admin/users/{id}", delete(delete_user))
        .route("/api/v1/admin/groups", get(list_groups).post(create_group))
        .route("/api/v1/admin/groups/{id}", delete(delete_group))
        .route("/api/v1/admin/roles", get(list_roles).post(create_role))
        .route("/api/v1/admin/roles/{id}", delete(delete_role))
        .route(
            "/api/v1/admin/api-keys",
            get(list_api_keys).post(create_api_key),
        )
        .route("/api/v1/admin/api-keys/{id}", delete(revoke_api_key))
        .route("/api/v1/admin/devices", get(list_devices))
        .route("/api/v1/admin/devices/register", post(register_device))
        .route(
            "/api/v1/admin/devices/{endpoint_id}/approve",
            post(approve_device),
        )
        .route(
            "/api/v1/admin/devices/{endpoint_id}/suspend",
            post(suspend_device),
        )
        .route("/api/v1/admin/devices/{endpoint_id}", delete(delete_device))
        .route(
            "/api/v1/admin/devices/{endpoint_id}/exit-node",
            post(set_device_exit_node),
        )
        .route(
            "/api/v1/admin/devices/{endpoint_id}/send-consent",
            post(set_device_send_consent),
        )
        .route(
            "/api/v1/admin/devices/{endpoint_id}/labels",
            get(get_device_labels).post(set_device_label),
        )
        .route(
            "/api/v1/admin/devices/{endpoint_id}/labels/{key}",
            delete(delete_device_label),
        )
        .route(
            "/api/v1/admin/devices/{endpoint_id}/tags",
            get(get_device_tags).post(add_device_tag),
        )
        .route(
            "/api/v1/admin/devices/{endpoint_id}/tags/{tag}",
            delete(remove_device_tag),
        )
        .route(
            "/api/v1/admin/devices/{endpoint_id}/expiry",
            patch(set_device_expiry),
        )
        .route("/api/v1/admin/tags", get(list_tags).post(create_tag))
        .route("/api/v1/admin/tags/{id}", delete(delete_tag))
        .route(
            "/api/v1/admin/enroll-tokens",
            get(list_enroll_tokens).post(create_enroll_token),
        )
        .route(
            "/api/v1/admin/enroll-tokens/{token_hash}",
            delete(revoke_enroll_token),
        )
        .route(
            "/api/v1/admin/posture/rules",
            get(list_posture_rules).post(create_posture_rule),
        )
        .route(
            "/api/v1/admin/posture/rules/{id}",
            delete(delete_posture_rule),
        )
        .route(
            "/api/v1/admin/posture/enforcement",
            post(set_posture_enforcement),
        )
        .route(
            "/api/v1/admin/posture/attributes",
            get(get_posture_attributes),
        )
        .route("/api/v1/admin/posture/recheck", post(posture_recheck))
        .route(
            "/api/v1/admin/posture/evaluations",
            get(list_posture_evaluations),
        )
        .route("/api/v1/admin/edges", get(list_edges).post(create_edge))
        .route("/api/v1/admin/edges/{id}/token", post(issue_edge_token))
        .route("/api/v1/admin/edges/{id}", delete(delete_edge))
        .route("/api/v1/admin/relays", get(list_relays).post(create_relay))
        .route("/api/v1/admin/relays/{id}/token", post(issue_relay_token))
        .route("/api/v1/admin/relays/{id}", delete(delete_relay))
        .route(
            "/api/v1/admin/tunnels",
            get(list_tunnels).post(create_tunnel),
        )
        .route("/api/v1/admin/tunnels/{id}", delete(delete_tunnel))
        .route("/api/v1/admin/tunnels/open", post(open_tunnel))
        .route("/api/v1/admin/tunnels/stop", post(stop_tunnel))
        .route("/api/v1/admin/tunnels/rules", get(list_tunnel_rules))
        .route(
            "/api/v1/admin/tunnels/{tunnel_id}/rules",
            post(add_tunnel_rule),
        )
        .route(
            "/api/v1/admin/tunnels/rules/{id}",
            delete(delete_tunnel_rule),
        )
        .route(
            "/api/v1/admin/routes/subnets",
            get(list_subnet_routes).post(add_subnet_route),
        )
        .route(
            "/api/v1/admin/routes/subnets/{id}",
            delete(delete_subnet_route),
        )
        .route(
            "/api/v1/admin/routes/hostnames",
            get(list_hostname_routes).post(add_hostname_route),
        )
        .route(
            "/api/v1/admin/routes/hostnames/{id}",
            delete(delete_hostname_route),
        )
        .route("/api/v1/admin/serves", get(list_serves).post(create_serve))
        .route("/api/v1/admin/serves/{id}", delete(delete_serve))
        .route("/api/v1/admin/serves/start", post(start_serve))
        .route("/api/v1/admin/serves/stop", post(stop_serve))
        .route(
            "/api/v1/admin/policies",
            get(list_policies).post(create_policy),
        )
        .route("/api/v1/admin/policies/{id}", delete(delete_policy))
        .route("/api/v1/admin/policies/diff", post(diff_policies))
        .route("/api/v1/admin/policies/drift", post(drift_policies))
        .route("/api/v1/admin/policies/history", get(policy_history))
        .route(
            "/api/v1/admin/ssh-policies",
            get(list_ssh_policies).post(create_ssh_policy),
        )
        .route("/api/v1/admin/ssh-policies/{id}", delete(delete_ssh_policy))
        .route("/api/v1/admin/ssh-sessions", get(list_ssh_sessions))
        .route(
            "/api/v1/admin/ssh-sessions/{id}/kill",
            post(kill_ssh_session),
        )
        .route("/api/v1/admin/ssh-recordings", get(list_ssh_recordings))
        .route("/api/v1/admin/transfers", get(list_transfers))
        .route("/api/v1/admin/transfers/{id}/decide", post(decide_transfer))
        .route("/api/v1/admin/transfers/send", post(send_file_push))
        .route("/api/v1/admin/transfers/accept", post(accept_transfer_push))
        .route("/api/v1/admin/transfers/reject", post(reject_transfer_push))
        .route("/api/v1/admin/audit", get(list_audit_logs))
        .route("/api/v1/admin/audit/ingest", post(audit_ingest))
        .route("/api/v1/admin/audit/verify", post(audit_verify))
        .route("/api/v1/admin/cas", get(list_cas))
        .route("/api/v1/admin/cas/rotate", post(rotate_ca))
}

#[allow(clippy::result_large_err)]
async fn auth_user(
    state: &SharedState,
    headers: &HeaderMap,
    peer_ip: Option<std::net::IpAddr>,
    transport: PeerTransport,
) -> Result<UserIdentity, Response> {
    require_user_with_transport(state, headers, peer_ip, transport)
        .await
        .map_err(|(c, m)| json_error(c, m))
}

#[allow(clippy::result_large_err)]
fn require_global_admin(id: &UserIdentity) -> Result<(), Response> {
    if id.admin {
        Ok(())
    } else {
        Err(json_error(
            StatusCode::FORBIDDEN,
            "admin privileges required",
        ))
    }
}

#[allow(clippy::result_large_err)]
async fn require_org_access(
    state: &SharedState,
    id: &UserIdentity,
    org_id: &str,
    write: bool,
    require_admin: bool,
) -> Result<(), Response> {
    if id.admin {
        return Ok(());
    }
    let orgs = resolve_org_candidates(&state.pool, org_id).await;
    let org_refs: Vec<&str> = orgs.iter().map(String::as_str).collect();
    require_warp_access(id, &org_refs, &[], write, require_admin).map_err(|(c, m)| json_error(c, m))
}

#[allow(clippy::result_large_err)]
async fn require_network_access(
    state: &SharedState,
    id: &UserIdentity,
    org_id: &str,
    network_id: &str,
    write: bool,
    require_admin: bool,
) -> Result<(), Response> {
    if id.admin {
        return Ok(());
    }
    let orgs = resolve_org_candidates(&state.pool, org_id).await;
    let nets = resolve_network_candidates(&state.pool, network_id).await;
    let org_refs: Vec<&str> = orgs.iter().map(String::as_str).collect();
    let net_refs: Vec<&str> = nets.iter().map(String::as_str).collect();
    require_warp_access(id, &org_refs, &net_refs, write, require_admin)
        .map_err(|(c, m)| json_error(c, m))
}

#[allow(clippy::result_large_err)]
async fn require_endpoint_access(
    state: &SharedState,
    id: &UserIdentity,
    endpoint_id: &str,
    write: bool,
) -> Result<(), Response> {
    if id.admin {
        return Ok(());
    }
    let scope = resolve_device_scope(&state.pool, endpoint_id)
        .await
        .map_err(|(c, m)| json_error(c, m))?;
    let Some(scope) = scope else {
        return Err(json_error(StatusCode::NOT_FOUND, "device not found"));
    };
    let orgs = scope.org_candidates();
    let nets = scope.network_candidates();
    require_warp_access(id, &orgs, &nets, write, false).map_err(|(c, m)| json_error(c, m))
}

fn db_err(ctx: &str, e: impl std::fmt::Display) -> Response {
    tracing::error!(error = %e, context = ctx, "admin API db error");
    let msg = e.to_string();
    if msg.contains("UNIQUE") {
        return json_error(StatusCode::CONFLICT, "resource already exists");
    }
    if msg.contains("not found") {
        return json_error(StatusCode::NOT_FOUND, msg);
    }
    json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal server error")
}

#[allow(clippy::result_large_err)]
async fn resolve_optional_org_for_read(
    state: &SharedState,
    id: &UserIdentity,
    org: Option<&str>,
) -> Result<Option<String>, Response> {
    match org {
        Some(raw) => {
            let org_id = admin::resolve_org_id(&state.pool, raw)
                .await
                .map_err(|e| json_error(StatusCode::NOT_FOUND, e.to_string()))?;
            require_org_access(state, id, &org_id, false, false).await?;
            Ok(Some(org_id))
        }
        None => {
            if !id.has_any_read_access() {
                return Err(json_error(
                    StatusCode::FORBIDDEN,
                    "insufficient WarpAccess permissions",
                ));
            }
            Ok(None)
        }
    }
}

async fn filter_by_org_access<T>(
    state: &SharedState,
    id: &UserIdentity,
    items: Vec<T>,
    org_of: impl Fn(&T) -> Option<&str>,
) -> Vec<T> {
    if id.admin {
        return items;
    }
    let mut cache: HashMap<String, bool> = HashMap::new();
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let allowed = match org_of(&item) {
            Some(org_id) => {
                if let Some(&ok) = cache.get(org_id) {
                    ok
                } else {
                    let cands = resolve_org_candidates(&state.pool, org_id).await;
                    let refs: Vec<&str> = cands.iter().map(String::as_str).collect();
                    let ok = id.allows_warp_access(&refs, &[], false, false);
                    cache.insert(org_id.to_string(), ok);
                    ok
                }
            }
            None => id.admin,
        };
        if allowed {
            out.push(item);
        }
    }
    out
}

async fn filter_by_org_or_network_access<T>(
    state: &SharedState,
    id: &UserIdentity,
    items: Vec<T>,
    scope_of: impl Fn(&T) -> (Option<String>, Option<Uuid>),
) -> Vec<T> {
    if id.admin {
        return items;
    }
    let mut org_cache: HashMap<String, Vec<String>> = HashMap::new();
    let mut net_cache: HashMap<Uuid, Vec<String>> = HashMap::new();
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let (org_opt, net_opt) = scope_of(&item);
        let org_cands: &[String] = match org_opt.as_deref() {
            Some(oid) => {
                if !org_cache.contains_key(oid) {
                    let c = resolve_org_candidates(&state.pool, oid).await;
                    org_cache.insert(oid.to_string(), c);
                }
                org_cache.get(oid).map(Vec::as_slice).unwrap_or(&[])
            }
            None => &[],
        };
        let net_cands: &[String] = match net_opt {
            Some(nid) => {
                if let std::collections::hash_map::Entry::Vacant(e) = net_cache.entry(nid) {
                    let c = resolve_network_candidates(&state.pool, &nid.to_string()).await;
                    e.insert(c);
                }
                net_cache.get(&nid).map(Vec::as_slice).unwrap_or(&[])
            }
            None => &[],
        };
        let org_refs: Vec<&str> = org_cands.iter().map(String::as_str).collect();
        let net_refs: Vec<&str> = net_cands.iter().map(String::as_str).collect();
        if id.allows_warp_access(&org_refs, &net_refs, false, false) {
            out.push(item);
        }
    }
    out
}

#[allow(clippy::result_large_err)]
async fn verify_org_network(
    pool: &sqlx::SqlitePool,
    org_id: &str,
    network_id: Uuid,
) -> Result<(), Response> {
    extended::resolve_org_network(pool, org_id, Some(network_id))
        .await
        .map(|_| ())
        .map_err(|e| json_error(StatusCode::NOT_FOUND, e.to_string()))
}

#[allow(clippy::result_large_err)]
async fn verify_endpoint_in_network(
    pool: &sqlx::SqlitePool,
    org_id: &str,
    network_id: Uuid,
    endpoint_id: &str,
) -> Result<(), Response> {
    let row: Option<(String,)> = sqlx::query_as(
        "SELECT d.organization_id \
         FROM devices d \
         JOIN network_memberships nm ON nm.endpoint_id = d.endpoint_id \
         WHERE d.endpoint_id = $1 AND nm.network_id = $2 LIMIT 1",
    )
    .bind(endpoint_id)
    .bind(network_id.to_string())
    .fetch_optional(pool)
    .await
    .map_err(|e| db_err("verify_endpoint_in_network", e))?;
    if row.as_ref().map(|(o,)| o.as_str()) != Some(org_id) {
        return Err(json_error(
            StatusCode::NOT_FOUND,
            format!("endpoint not found in network: {endpoint_id}"),
        ));
    }
    Ok(())
}

#[allow(clippy::result_large_err)]
async fn verify_edge_in_org(
    pool: &sqlx::SqlitePool,
    org_id: &str,
    edge_id: Uuid,
) -> Result<String, Response> {
    let domain: Option<String> =
        sqlx::query_scalar("SELECT domain FROM edges WHERE id = $1 AND organization_id = $2")
            .bind(edge_id.to_string())
            .bind(org_id)
            .fetch_optional(pool)
            .await
            .map_err(|e| db_err("verify_edge_in_org", e))?;
    domain.ok_or_else(|| json_error(StatusCode::NOT_FOUND, "edge not found in organization"))
}

#[derive(Deserialize)]
struct OrgFilterQuery {
    #[serde(default)]
    org: Option<String>,
}

// ---------- OpenAPI 3.1 Schema ----------

async fn schema_handler() -> impl IntoResponse {
    const ENDPOINTS: &[(&str, &[(&str, &str)])] = &[
        ("/healthz", &[("get", "Liveness check")]),
        ("/readyz", &[("get", "Readiness check")]),
        ("/api/v1/schema", &[("get", "OpenAPI 3.1 schema document")]),
        (
            "/api/v1/auth/whoami",
            &[("get", "Return authenticated caller identity")],
        ),
        (
            "/api/v1/auth/cli-login",
            &[("get", "Browser CLI login redirect")],
        ),
        (
            "/api/v1/auth/cli-exchange",
            &[("post", "Exchange browser login code for PQ JWS")],
        ),
        (
            "/api/v1/auth/ssh-keys",
            &[
                ("get", "List registered SSH keys"),
                ("post", "Register an SSH key with scoped permissions"),
            ],
        ),
        (
            "/api/v1/auth/ssh-keys/{id}",
            &[("delete", "Revoke an SSH key")],
        ),
        (
            "/api/v1/auth/ssh/challenge",
            &[("post", "Mint SSH login challenge")],
        ),
        (
            "/api/v1/auth/ssh/verify",
            &[("post", "Verify SSH signature and mint PQ JWS")],
        ),
        (
            "/api/v1/tokens",
            &[
                ("get", "List PQ auth tokens"),
                ("post", "Create PQ auth token"),
            ],
        ),
        (
            "/api/v1/tokens/{jti}",
            &[
                ("get", "Show PQ auth token metadata"),
                ("delete", "Revoke PQ auth token by JTI"),
            ],
        ),
        (
            "/api/v1/tokens/{jti}/rotate",
            &[("post", "Rotate PQ auth token")],
        ),
        (
            "/api/v1/admin/stats",
            &[("get", "Control-plane summary counts")],
        ),
        (
            "/api/v1/admin/snapshot",
            &[("get", "Full control-plane inventory snapshot")],
        ),
        (
            "/api/v1/admin/orgs",
            &[
                ("get", "List organizations"),
                ("post", "Create organization"),
            ],
        ),
        (
            "/api/v1/admin/orgs/{org}",
            &[("delete", "Delete organization")],
        ),
        (
            "/api/v1/admin/networks",
            &[("get", "List networks"), ("post", "Create network")],
        ),
        (
            "/api/v1/admin/networks/{id}",
            &[("delete", "Delete network")],
        ),
        (
            "/api/v1/admin/networks/{id}/validate",
            &[("post", "Validate network state")],
        ),
        (
            "/api/v1/admin/domains",
            &[
                ("get", "List custom domains"),
                ("post", "Add custom domain"),
            ],
        ),
        (
            "/api/v1/admin/domains/{id}",
            &[("delete", "Delete custom domain")],
        ),
        (
            "/api/v1/admin/users",
            &[("get", "List users"), ("post", "Invite user")],
        ),
        (
            "/api/v1/admin/users/{id}/role",
            &[("patch", "Set user role")],
        ),
        ("/api/v1/admin/users/{id}", &[("delete", "Delete user")]),
        (
            "/api/v1/admin/groups",
            &[("get", "List node groups"), ("post", "Create node group")],
        ),
        (
            "/api/v1/admin/groups/{id}",
            &[("delete", "Delete node group")],
        ),
        (
            "/api/v1/admin/roles",
            &[("get", "List roles"), ("post", "Create role")],
        ),
        ("/api/v1/admin/roles/{id}", &[("delete", "Delete role")]),
        (
            "/api/v1/admin/api-keys",
            &[("get", "List API keys"), ("post", "Create API key")],
        ),
        (
            "/api/v1/admin/api-keys/{id}",
            &[("delete", "Revoke API key")],
        ),
        ("/api/v1/admin/devices", &[("get", "List devices")]),
        (
            "/api/v1/admin/devices/register",
            &[("post", "Register device")],
        ),
        (
            "/api/v1/admin/devices/{endpoint_id}/approve",
            &[("post", "Approve device")],
        ),
        (
            "/api/v1/admin/devices/{endpoint_id}/suspend",
            &[("post", "Suspend device")],
        ),
        (
            "/api/v1/admin/devices/{endpoint_id}",
            &[("delete", "Delete device")],
        ),
        (
            "/api/v1/admin/devices/{endpoint_id}/exit-node",
            &[("post", "Configure device exit-node")],
        ),
        (
            "/api/v1/admin/devices/{endpoint_id}/send-consent",
            &[("post", "Configure device file-send consent")],
        ),
        (
            "/api/v1/admin/devices/{endpoint_id}/labels",
            &[("get", "Get device labels"), ("post", "Set device label")],
        ),
        (
            "/api/v1/admin/devices/{endpoint_id}/labels/{key}",
            &[("delete", "Delete device label")],
        ),
        (
            "/api/v1/admin/devices/{endpoint_id}/tags",
            &[("get", "Get device tags"), ("post", "Add device tag")],
        ),
        (
            "/api/v1/admin/devices/{endpoint_id}/tags/{tag}",
            &[("delete", "Remove device tag")],
        ),
        (
            "/api/v1/admin/devices/{endpoint_id}/expiry",
            &[("patch", "Set device inactivity expiry")],
        ),
        (
            "/api/v1/admin/tags",
            &[
                ("get", "List tag definitions"),
                ("post", "Add tag definition"),
            ],
        ),
        (
            "/api/v1/admin/tags/{id}",
            &[("delete", "Delete tag definition")],
        ),
        (
            "/api/v1/admin/enroll-tokens",
            &[
                ("get", "List enrollment tokens"),
                ("post", "Create enrollment token"),
            ],
        ),
        (
            "/api/v1/admin/enroll-tokens/{token_hash}",
            &[("delete", "Revoke enrollment token")],
        ),
        (
            "/api/v1/admin/posture/rules",
            &[("get", "List posture rules"), ("post", "Add posture rule")],
        ),
        (
            "/api/v1/admin/posture/rules/{id}",
            &[("delete", "Delete posture rule")],
        ),
        (
            "/api/v1/admin/posture/enforcement",
            &[("post", "Set posture enforcement mode")],
        ),
        (
            "/api/v1/admin/posture/attributes",
            &[("get", "Get device posture attributes")],
        ),
        (
            "/api/v1/admin/posture/recheck",
            &[("post", "Trigger device posture recheck")],
        ),
        (
            "/api/v1/admin/posture/evaluations",
            &[("get", "List posture evaluations")],
        ),
        (
            "/api/v1/admin/edges",
            &[("get", "List edges"), ("post", "Create edge")],
        ),
        (
            "/api/v1/admin/edges/{id}/token",
            &[("post", "Issue edge registration token")],
        ),
        ("/api/v1/admin/edges/{id}", &[("delete", "Delete edge")]),
        (
            "/api/v1/admin/relays",
            &[("get", "List relays"), ("post", "Create relay")],
        ),
        (
            "/api/v1/admin/relays/{id}/token",
            &[("post", "Issue relay registration token")],
        ),
        ("/api/v1/admin/relays/{id}", &[("delete", "Delete relay")]),
        (
            "/api/v1/admin/tunnels",
            &[("get", "List tunnels"), ("post", "Create tunnel")],
        ),
        ("/api/v1/admin/tunnels/{id}", &[("delete", "Delete tunnel")]),
        (
            "/api/v1/admin/tunnels/open",
            &[("post", "Push OpenTunnel command to agent")],
        ),
        (
            "/api/v1/admin/tunnels/stop",
            &[("post", "Push StopTunnel command to agent")],
        ),
        (
            "/api/v1/admin/tunnels/rules",
            &[("get", "List tunnel routing rules")],
        ),
        (
            "/api/v1/admin/tunnels/{tunnel_id}/rules",
            &[("post", "Add tunnel routing rule")],
        ),
        (
            "/api/v1/admin/tunnels/rules/{id}",
            &[("delete", "Delete tunnel routing rule")],
        ),
        (
            "/api/v1/admin/routes/subnets",
            &[("get", "List subnet routes"), ("post", "Add subnet route")],
        ),
        (
            "/api/v1/admin/routes/subnets/{id}",
            &[("delete", "Delete subnet route")],
        ),
        (
            "/api/v1/admin/routes/hostnames",
            &[
                ("get", "List hostname routes"),
                ("post", "Add hostname route"),
            ],
        ),
        (
            "/api/v1/admin/routes/hostnames/{id}",
            &[("delete", "Delete hostname route")],
        ),
        (
            "/api/v1/admin/serves",
            &[("get", "List serves"), ("post", "Create serve")],
        ),
        ("/api/v1/admin/serves/{id}", &[("delete", "Delete serve")]),
        (
            "/api/v1/admin/serves/start",
            &[("post", "Push StartServe command to agent")],
        ),
        (
            "/api/v1/admin/serves/stop",
            &[("post", "Push StopServe command to agent")],
        ),
        (
            "/api/v1/admin/policies",
            &[("get", "List policies"), ("post", "Add policy rule")],
        ),
        (
            "/api/v1/admin/policies/{id}",
            &[("delete", "Delete policy rule")],
        ),
        (
            "/api/v1/admin/policies/diff",
            &[("post", "Diff desired policy against live rules")],
        ),
        (
            "/api/v1/admin/policies/drift",
            &[("post", "Check policy drift against live rules")],
        ),
        (
            "/api/v1/admin/policies/history",
            &[("get", "List policy revision history")],
        ),
        (
            "/api/v1/admin/ssh-policies",
            &[("get", "List SSH policies"), ("post", "Add SSH policy")],
        ),
        (
            "/api/v1/admin/ssh-policies/{id}",
            &[("delete", "Delete SSH policy")],
        ),
        (
            "/api/v1/admin/ssh-sessions",
            &[("get", "List SSH sessions")],
        ),
        (
            "/api/v1/admin/ssh-sessions/{id}/kill",
            &[("post", "Terminate SSH session")],
        ),
        (
            "/api/v1/admin/ssh-recordings",
            &[("get", "List SSH recordings")],
        ),
        ("/api/v1/admin/transfers", &[("get", "List file transfers")]),
        (
            "/api/v1/admin/transfers/{id}/decide",
            &[("post", "Accept or reject pending transfer")],
        ),
        (
            "/api/v1/admin/transfers/send",
            &[("post", "Push SendFile command to agent")],
        ),
        (
            "/api/v1/admin/transfers/accept",
            &[("post", "Push AcceptTransfer command to agent")],
        ),
        (
            "/api/v1/admin/transfers/reject",
            &[("post", "Push RejectTransfer command to agent")],
        ),
        ("/api/v1/admin/audit", &[("get", "List audit log events")]),
        (
            "/api/v1/admin/audit/ingest",
            &[("post", "Ingest audit events")],
        ),
        (
            "/api/v1/admin/audit/verify",
            &[("post", "Verify organization audit HMAC chain")],
        ),
        ("/api/v1/admin/cas", &[("get", "List internal CAs")]),
        (
            "/api/v1/admin/cas/rotate",
            &[("post", "Rotate organization internal CA")],
        ),
    ];

    let mut paths = serde_json::Map::new();
    for (path, methods) in ENDPOINTS {
        let mut ops = serde_json::Map::new();
        for (method, summary) in *methods {
            ops.insert((*method).to_string(), json!({ "summary": summary }));
        }
        paths.insert((*path).to_string(), Value::Object(ops));
    }

    (
        StatusCode::OK,
        Json(json!({
            "openapi": "3.1.0",
            "info": {
                "title": "Warp Control Plane API",
                "version": env!("CARGO_PKG_VERSION"),
            },
            "components": {
                "securitySchemes": {
                    "bearerAuth": {
                        "type": "http",
                        "scheme": "bearer",
                        "bearerFormat": "PQ-JWS"
                    }
                }
            },
            "security": [{ "bearerAuth": [] }],
            "paths": Value::Object(paths)
        })),
    )
}

// ---------- Tokens CRUD ----------

#[derive(Deserialize)]
struct ListTokensQuery {
    #[serde(default)]
    subject: Option<String>,
}

async fn list_tokens(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Query(q): Query<ListTokensQuery>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let filter_sub = match q.subject {
        Some(sub) => {
            if !id.admin && sub != id.sub {
                return json_error(
                    StatusCode::FORBIDDEN,
                    "cannot list another subject's tokens",
                );
            }
            Some(sub)
        }
        None if id.admin => None,
        None => Some(id.sub.clone()),
    };
    let rows: Result<Vec<AuthTokenRow>, _> = match filter_sub {
        Some(sub) => {
            sqlx::query_as(
                "SELECT jti, name, subject, expires_at, revoked, created_at \
                 FROM auth_tokens WHERE subject = $1 ORDER BY created_at DESC",
            )
            .bind(sub)
            .fetch_all(&state.pool)
            .await
        }
        None => {
            sqlx::query_as(
                "SELECT jti, name, subject, expires_at, revoked, created_at \
                 FROM auth_tokens ORDER BY created_at DESC",
            )
            .fetch_all(&state.pool)
            .await
        }
    };
    match rows {
        Ok(tokens) => (StatusCode::OK, Json(json!({ "tokens": tokens }))).into_response(),
        Err(e) => db_err("list_tokens", e),
    }
}

async fn get_token(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Path(jti): Path<String>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let row: Option<AuthTokenRow> = match sqlx::query_as(
        "SELECT jti, name, subject, expires_at, revoked, created_at FROM auth_tokens WHERE jti = $1",
    )
    .bind(&jti)
    .fetch_optional(&state.pool)
    .await
    {
        Ok(r) => r,
        Err(e) => return db_err("get_token", e),
    };
    let Some(row) = row else {
        return json_error(StatusCode::NOT_FOUND, "token not found");
    };
    if !id.admin && row.subject != id.sub {
        return json_error(
            StatusCode::FORBIDDEN,
            "cannot inspect another subject's token",
        );
    }
    (StatusCode::OK, Json(row)).into_response()
}

#[derive(Deserialize)]
struct CreateTokenReq {
    #[serde(default)]
    sub: Option<String>,
    #[serde(default = "default_token_name")]
    name: String,
    #[serde(default)]
    alg: Option<String>,
    #[serde(default)]
    ttl_seconds: Option<u64>,
    #[serde(default)]
    admin: bool,
    #[serde(default)]
    permissions: Option<WarpAccess>,
    #[serde(default)]
    audiences: Vec<String>,
}

fn default_token_name() -> String {
    "api-token".to_string()
}

async fn create_token(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Json(req): Json<CreateTokenReq>,
) -> Response {
    let caller = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let target_sub = req.sub.unwrap_or_else(|| caller.sub.clone());
    if !caller.admin && target_sub != caller.sub {
        return json_error(
            StatusCode::FORBIDDEN,
            "cannot mint token for another subject",
        );
    }
    if req.admin && !caller.admin {
        return json_error(StatusCode::FORBIDDEN, "cannot escalate token to admin");
    }
    let allowed_aud = state
        .user_auth
        .verifier
        .audience
        .as_deref()
        .unwrap_or(SERVICE_NAME);
    if !caller.admin && req.audiences.iter().any(|a| a != allowed_aud) {
        return json_error(
            StatusCode::FORBIDDEN,
            "admin privileges required to mint cross-service audiences",
        );
    }
    let perms = match req.permissions {
        Some(requested) => {
            if !caller.admin && !caller.permissions.is_subset_of(false, &requested) {
                return json_error(
                    StatusCode::FORBIDDEN,
                    "requested token permissions exceed caller permissions",
                );
            }
            requested
        }
        None => {
            if caller.admin && req.admin {
                WarpAccess::default()
            } else {
                caller.permissions.clone()
            }
        }
    };
    let chosen_alg = match req.alg.as_deref() {
        Some(raw) => match raw.parse::<TokenAlg>() {
            Ok(TokenAlg::Hs256) => {
                return json_error(StatusCode::BAD_REQUEST, "HS256 is verify-only");
            }
            Ok(a) => Some(a),
            Err(e) => return json_error(StatusCode::BAD_REQUEST, e.to_string()),
        },
        None => None,
    };
    let mut ttl_secs = req.ttl_seconds.unwrap_or(DEFAULT_MINTED_TOKEN_TTL_SECS);
    if ttl_secs == 0 {
        return json_error(StatusCode::BAD_REQUEST, "ttl_seconds must be positive");
    }
    if !caller.admin
        && let Some(caller_exp) = caller.token_exp
    {
        let rem = caller_exp.saturating_sub(unix_now());
        if rem == 0 {
            return json_error(StatusCode::UNAUTHORIZED, "caller token expired");
        }
        ttl_secs = ttl_secs.min(rem);
    }

    let perms_json = match serde_json::to_string(&perms) {
        Ok(s) => s,
        Err(e) => return db_err("create_token_perms", e),
    };
    let effective_admin = caller.admin && req.admin;
    let warp_opt = if perms.orgs.is_empty() && perms.networks.is_empty() {
        None
    } else {
        Some(perms)
    };
    let servworks = ServworksClaims {
        admin: effective_admin,
        warp: warp_opt,
        ..Default::default()
    };
    let (token, claims, sign_alg) = match state.user_auth.verifier.issue(
        target_sub,
        Duration::from_secs(ttl_secs),
        req.audiences,
        servworks,
        chosen_alg,
    ) {
        Ok(v) => v,
        Err(e) => {
            return json_error(
                StatusCode::SERVICE_UNAVAILABLE,
                format!("token signing unavailable: {e}"),
            );
        }
    };
    if let Err(e) = sqlx::query(
        "INSERT INTO auth_tokens \
         (jti, name, subject, expires_at, revoked, created_at, parent_jti, admin, permissions_json) \
         VALUES ($1, $2, $3, $4, 0, $5, $6, $7, $8)",
    )
    .bind(&claims.jti)
    .bind(&req.name)
    .bind(&claims.sub)
    .bind(claims.exp as i64)
    .bind(claims.iat as i64)
    .bind(caller.jti.as_deref())
    .bind(i64::from(effective_admin))
    .bind(&perms_json)
    .execute(&state.pool)
    .await
    {
        return db_err("create_token", e);
    }
    (
        StatusCode::CREATED,
        Json(json!({
            "token": token,
            "jti": claims.jti,
            "sub": claims.sub,
            "name": req.name,
            "alg": sign_alg.as_str(),
            "expires_at": claims.exp,
        })),
    )
        .into_response()
}

#[derive(sqlx::FromRow)]
struct AuthTokenFullRow {
    name: String,
    subject: String,
    expires_at: i64,
    revoked: i64,
    created_at: i64,
    parent_jti: Option<String>,
    admin: i64,
    permissions_json: Option<String>,
}

async fn rotate_token(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Path(jti): Path<String>,
) -> Response {
    let caller = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let existing: Option<AuthTokenFullRow> = match sqlx::query_as(
        "SELECT name, subject, expires_at, revoked, created_at, parent_jti, admin, permissions_json \
         FROM auth_tokens WHERE jti = $1",
    )
    .bind(&jti)
    .fetch_optional(&state.pool)
    .await
    {
        Ok(r) => r,
        Err(e) => return db_err("rotate_token_lookup", e),
    };
    let Some(existing) = existing else {
        return json_error(StatusCode::NOT_FOUND, "token not found");
    };
    if !caller.admin && existing.subject != caller.sub {
        return json_error(
            StatusCode::FORBIDDEN,
            "cannot rotate another subject's token",
        );
    }
    let now = unix_now();
    if existing.revoked != 0 {
        return json_error(StatusCode::CONFLICT, "token is already revoked");
    }
    if existing.expires_at <= now as i64 {
        return json_error(StatusCode::CONFLICT, "token is expired");
    }
    match is_jti_revoked_chain(&state.pool, &jti).await {
        Ok(true) => return json_error(StatusCode::CONFLICT, "token parent session is revoked"),
        Ok(false) => {}
        Err((c, m)) => return json_error(c, m),
    }

    let (target_admin, target_perms): (bool, WarpAccess) = if let Some(raw) = existing
        .permissions_json
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        match serde_json::from_str(raw) {
            Ok(p) => (existing.admin != 0, p),
            Err(e) => return db_err("rotate_token_perms_parse", e),
        }
    } else if caller.jti.as_deref() == Some(jti.as_str()) {
        (caller.admin, caller.permissions.clone())
    } else {
        return json_error(
            StatusCode::CONFLICT,
            "legacy token lacks stored permissions; mint a new token instead",
        );
    };
    if !caller.admin {
        if target_admin {
            return json_error(
                StatusCode::FORBIDDEN,
                "admin privileges required to rotate an admin token",
            );
        }
        if !caller.permissions.is_subset_of(false, &target_perms) {
            return json_error(
                StatusCode::FORBIDDEN,
                "caller permissions do not cover target token permissions",
            );
        }
    }

    let mut ttl_secs = if existing.expires_at > existing.created_at {
        (existing.expires_at - existing.created_at) as u64
    } else {
        DEFAULT_MINTED_TOKEN_TTL_SECS
    };
    if !caller.admin
        && let Some(caller_exp) = caller.token_exp
    {
        let rem = caller_exp.saturating_sub(now);
        if rem == 0 {
            return json_error(StatusCode::UNAUTHORIZED, "caller token expired");
        }
        ttl_secs = ttl_secs.min(rem);
    }

    let alg = match state.user_auth.verifier.default_signing_alg() {
        Ok(a) => a,
        Err(_) => {
            return json_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "server has no PQ token signing key configured",
            );
        }
    };
    let perms_json = match serde_json::to_string(&target_perms) {
        Ok(s) => s,
        Err(e) => return db_err("rotate_token_perms_ser", e),
    };
    let warp_opt = if target_perms.orgs.is_empty() && target_perms.networks.is_empty() {
        None
    } else {
        Some(target_perms)
    };
    let servworks = ServworksClaims {
        admin: target_admin,
        warp: warp_opt,
        ..Default::default()
    };
    let (token, claims, sign_alg) = match state.user_auth.verifier.issue(
        existing.subject.clone(),
        Duration::from_secs(ttl_secs),
        Vec::new(),
        servworks,
        Some(alg),
    ) {
        Ok(v) => v,
        Err(e) => return db_err("rotate_token_sign", e),
    };

    let mut tx = match begin_write(&state.pool).await {
        Ok(t) => t,
        Err(e) => return db_err("rotate_token_tx", e),
    };
    let revoked =
        match sqlx::query("UPDATE auth_tokens SET revoked = 1 WHERE jti = $1 AND revoked = 0")
            .bind(&jti)
            .execute(&mut *tx)
            .await
        {
            Ok(r) => r,
            Err(e) => return db_err("rotate_token_revoke", e),
        };
    if revoked.rows_affected() != 1 {
        return json_error(StatusCode::CONFLICT, "token already rotated or revoked");
    }
    if let Err(e) = sqlx::query(
        "INSERT INTO auth_tokens \
         (jti, name, subject, expires_at, revoked, created_at, parent_jti, admin, permissions_json) \
         VALUES ($1, $2, $3, $4, 0, $5, $6, $7, $8)",
    )
    .bind(&claims.jti)
    .bind(&existing.name)
    .bind(&claims.sub)
    .bind(claims.exp as i64)
    .bind(claims.iat as i64)
    .bind(existing.parent_jti.as_deref())
    .bind(i64::from(target_admin))
    .bind(&perms_json)
    .execute(&mut *tx)
    .await
    {
        return db_err("rotate_token_insert", e);
    }
    if let Err(e) = tx.commit().await {
        return db_err("rotate_token_commit", e);
    }
    (
        StatusCode::OK,
        Json(json!({
            "rotated_from": jti,
            "token": token,
            "jti": claims.jti,
            "sub": claims.sub,
            "alg": sign_alg.as_str(),
            "expires_at": claims.exp,
        })),
    )
        .into_response()
}

async fn revoke_token(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Path(jti): Path<String>,
) -> Response {
    let caller = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let existing: Option<(String, i64)> =
        match sqlx::query_as("SELECT subject, expires_at FROM auth_tokens WHERE jti = $1")
            .bind(&jti)
            .fetch_optional(&state.pool)
            .await
        {
            Ok(r) => r,
            Err(e) => return db_err("revoke_token_lookup", e),
        };
    let (sub, exp) = match existing {
        Some((s, e)) => {
            if !caller.admin && s != caller.sub {
                return json_error(
                    StatusCode::FORBIDDEN,
                    "cannot revoke another subject's token",
                );
            }
            (Some(s), Some(e))
        }
        None => {
            if !caller.admin && caller.jti.as_deref() != Some(jti.as_str()) {
                return json_error(
                    StatusCode::FORBIDDEN,
                    "admin privileges required to revoke unknown jti",
                );
            }
            (Some(caller.sub), caller.token_exp.map(|e| e as i64))
        }
    };
    if let Err(e) = upsert_revocation_tombstone(&state.pool, &jti, sub.as_deref(), exp).await {
        return db_err("revoke_token", e);
    }
    (StatusCode::OK, Json(json!({ "jti": jti, "revoked": true }))).into_response()
}

// ---------- Stats & Snapshot ----------

async fn stats_handler(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    if let Err(r) = require_global_admin(&id) {
        return r;
    }
    match admin::query_stats(&state.pool).await {
        Ok(stats) => (StatusCode::OK, Json(stats)).into_response(),
        Err(e) => db_err("stats", e),
    }
}

async fn snapshot_handler(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    if let Err(r) = require_global_admin(&id) {
        return r;
    }
    match admin::build_snapshot(&state.pool).await {
        Ok(snap) => (StatusCode::OK, Json(snap)).into_response(),
        Err(e) => db_err("snapshot", e),
    }
}

// ---------- Organizations ----------

async fn list_orgs(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    if !id.has_any_read_access() {
        return json_error(StatusCode::FORBIDDEN, "insufficient WarpAccess permissions");
    }
    let rows = match admin::list_orgs(&state.pool).await {
        Ok(r) => r,
        Err(e) => return db_err("list_orgs", e),
    };
    let filtered = if id.admin {
        rows
    } else {
        rows.into_iter()
            .filter(|o| id.allows_warp_access(&[&o.id, &o.slug], &[], false, false))
            .collect()
    };
    (StatusCode::OK, Json(json!({ "organizations": filtered }))).into_response()
}

#[derive(Deserialize)]
struct CreateOrgReq {
    name: String,
    slug: String,
    #[serde(default)]
    id: Option<String>,
    #[serde(default = "default_true")]
    quick_enroll: bool,
}

fn default_true() -> bool {
    true
}

async fn create_org(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Json(req): Json<CreateOrgReq>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    if let Err(r) = require_global_admin(&id) {
        return r;
    }
    let org_id = req.id.unwrap_or_else(|| Uuid::now_v7().to_string());
    let row: Result<OrgSummary, _> = sqlx::query_as(
        "INSERT INTO organization (id, name, slug, quick_enroll_enabled) \
         VALUES ($1, $2, $3, $4) \
         RETURNING id, name, slug, quick_enroll_enabled, snapshot_version, created_at",
    )
    .bind(&org_id)
    .bind(&req.name)
    .bind(&req.slug)
    .bind(req.quick_enroll)
    .fetch_one(&state.pool)
    .await;
    match row {
        Ok(r) => (StatusCode::CREATED, Json(r)).into_response(),
        Err(e) => db_err("create_org", e),
    }
}

async fn delete_org(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Path(org): Path<String>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    if let Err(r) = require_global_admin(&id) {
        return r;
    }
    let org_id = match admin::resolve_org_id(&state.pool, &org).await {
        Ok(o) => o,
        Err(e) => return json_error(StatusCode::NOT_FOUND, e.to_string()),
    };
    if let Err(e) = sqlx::query("DELETE FROM organization WHERE id = $1")
        .bind(&org_id)
        .execute(&state.pool)
        .await
    {
        return db_err("delete_org", e);
    }
    (StatusCode::OK, Json(json!({ "deleted": org_id }))).into_response()
}

// ---------- Networks ----------

async fn list_networks(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Query(q): Query<OrgFilterQuery>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let org_id = match resolve_optional_org_for_read(&state, &id, q.org.as_deref()).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    let rows = match admin::list_networks(&state.pool, org_id.as_deref()).await {
        Ok(r) => r,
        Err(e) => return db_err("list_networks", e),
    };
    let filtered = if id.admin {
        rows
    } else {
        let mut out = Vec::new();
        for n in rows {
            let orgs = resolve_org_candidates(&state.pool, &n.organization_id).await;
            let org_refs: Vec<&str> = orgs.iter().map(String::as_str).collect();
            let nid = n.id.to_string();
            if id.allows_warp_access(&org_refs, &[&nid, &n.name], false, false) {
                out.push(n);
            }
        }
        out
    };
    (StatusCode::OK, Json(json!({ "networks": filtered }))).into_response()
}

#[derive(Deserialize)]
struct CreateNetworkReq {
    org: String,
    name: String,
    #[serde(default = "default_cidr")]
    cidr: String,
    #[serde(default = "default_mtu")]
    mtu: i32,
    #[serde(default = "default_allow")]
    default_action: String,
}

fn default_cidr() -> String {
    "10.7.0.0/24".into()
}
fn default_mtu() -> i32 {
    1280
}
fn default_allow() -> String {
    "allow".into()
}

async fn create_network(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Json(req): Json<CreateNetworkReq>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let org_id = match admin::resolve_org_id(&state.pool, &req.org).await {
        Ok(o) => o,
        Err(e) => return json_error(StatusCode::NOT_FOUND, e.to_string()),
    };
    if let Err(r) = require_org_access(&state, &id, &org_id, true, false).await {
        return r;
    }
    let nid = Uuid::now_v7().to_string();
    let row: Result<NetworkRow, _> = sqlx::query_as(
        "INSERT INTO networks (id, organization_id, name, cidr, mtu, default_action) \
         VALUES ($1, $2, $3, $4, $5, $6) \
         RETURNING id, organization_id, name, cidr, mtu, default_action, version, created_at",
    )
    .bind(&nid)
    .bind(&org_id)
    .bind(&req.name)
    .bind(&req.cidr)
    .bind(req.mtu)
    .bind(&req.default_action)
    .fetch_one(&state.pool)
    .await;
    match row.and_then(|r| r.into_summary().map_err(|_| sqlx::Error::RowNotFound)) {
        Ok(s) => (StatusCode::CREATED, Json(s)).into_response(),
        Err(e) => db_err("create_network", e),
    }
}

async fn delete_network(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Path(net_id): Path<Uuid>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let net_str = net_id.to_string();
    let org: Option<(String,)> =
        match sqlx::query_as("SELECT organization_id FROM networks WHERE id = $1")
            .bind(&net_str)
            .fetch_optional(&state.pool)
            .await
        {
            Ok(r) => r,
            Err(e) => return db_err("delete_network_lookup", e),
        };
    let Some((org_id,)) = org else {
        return json_error(StatusCode::NOT_FOUND, "network not found");
    };
    if let Err(r) = require_network_access(&state, &id, &org_id, &net_str, true, false).await {
        return r;
    }
    if let Err(e) = sqlx::query("DELETE FROM networks WHERE id = $1")
        .bind(&net_str)
        .execute(&state.pool)
        .await
    {
        return db_err("delete_network", e);
    }
    (StatusCode::OK, Json(json!({ "deleted": net_id }))).into_response()
}

async fn validate_network(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Path(net_id): Path<Uuid>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let net_str = net_id.to_string();
    let row: Option<(String, i64)> =
        match sqlx::query_as("SELECT organization_id, version FROM networks WHERE id = $1")
            .bind(&net_str)
            .fetch_optional(&state.pool)
            .await
        {
            Ok(r) => r,
            Err(e) => return db_err("validate_network", e),
        };
    let Some((organization_id, version)) = row else {
        return json_error(StatusCode::NOT_FOUND, "network not found");
    };
    if let Err(r) =
        require_network_access(&state, &id, &organization_id, &net_str, false, false).await
    {
        return r;
    }
    let count: (i64,) =
        match sqlx::query_as("SELECT COUNT(*) FROM network_memberships WHERE network_id = $1")
            .bind(&net_str)
            .fetch_one(&state.pool)
            .await
        {
            Ok(c) => c,
            Err(e) => return db_err("validate_network_count", e),
        };
    (
        StatusCode::OK,
        Json(json!({
            "network_id": net_id,
            "organization_id": organization_id,
            "version": version,
            "device_count": count.0,
        })),
    )
        .into_response()
}

// ---------- Domains ----------

async fn list_domains(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Query(q): Query<OrgFilterQuery>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let org_id = match resolve_optional_org_for_read(&state, &id, q.org.as_deref()).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    let rows = match extended::list_domains(&state.pool).await {
        Ok(r) => r,
        Err(e) => return db_err("list_domains", e),
    };
    let rows: Vec<_> = match org_id {
        Some(ref oid) => rows
            .into_iter()
            .filter(|d| &d.organization_id == oid)
            .collect(),
        None => filter_by_org_access(&state, &id, rows, |d| Some(d.organization_id.as_str())).await,
    };
    (StatusCode::OK, Json(json!({ "domains": rows }))).into_response()
}

#[derive(Deserialize)]
struct CreateDomainReq {
    org: String,
    domain: String,
    #[serde(default)]
    edge: Option<Uuid>,
    #[serde(default = "default_tls_mode")]
    tls_mode: String,
}

fn default_tls_mode() -> String {
    "acme_http01".into()
}

async fn create_domain(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Json(req): Json<CreateDomainReq>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let org_id = match admin::resolve_org_id(&state.pool, &req.org).await {
        Ok(o) => o,
        Err(e) => return json_error(StatusCode::NOT_FOUND, e.to_string()),
    };
    if let Err(r) = require_org_access(&state, &id, &org_id, true, false).await {
        return r;
    }
    if let Some(edge_id) = req.edge
        && let Err(r) = verify_edge_in_org(&state.pool, &org_id, edge_id).await
    {
        return r;
    }
    let did = Uuid::now_v7().to_string();
    let row: Result<DomainRow, _> = sqlx::query_as(
        "INSERT INTO organization_domains (id, organization_id, domain, edge_id, tls_mode, verified) \
         VALUES ($1, $2, $3, $4, $5, 0) \
         RETURNING id, organization_id, domain, edge_id, tls_mode, verified, cert_valid_until, created_at",
    )
    .bind(&did)
    .bind(&org_id)
    .bind(&req.domain)
    .bind(req.edge.map(|e| e.to_string()))
    .bind(&req.tls_mode)
    .fetch_one(&state.pool)
    .await;
    match row.and_then(|r| r.into_summary().map_err(|_| sqlx::Error::RowNotFound)) {
        Ok(s) => (StatusCode::CREATED, Json(s)).into_response(),
        Err(e) => db_err("create_domain", e),
    }
}

async fn delete_domain(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Path(dom_id): Path<Uuid>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let existing: Option<(String,)> =
        match sqlx::query_as("SELECT organization_id FROM organization_domains WHERE id = $1")
            .bind(dom_id.to_string())
            .fetch_optional(&state.pool)
            .await
        {
            Ok(r) => r,
            Err(e) => return db_err("delete_domain_lookup", e),
        };
    let Some((org_id,)) = existing else {
        return json_error(StatusCode::NOT_FOUND, "domain not found");
    };
    if let Err(r) = require_org_access(&state, &id, &org_id, true, false).await {
        return r;
    }
    if let Err(e) = sqlx::query("DELETE FROM organization_domains WHERE id = $1")
        .bind(dom_id.to_string())
        .execute(&state.pool)
        .await
    {
        return db_err("delete_domain", e);
    }
    (StatusCode::OK, Json(json!({ "deleted": dom_id }))).into_response()
}

// ---------- Users ----------

async fn list_users(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    if let Err(r) = require_global_admin(&id) {
        return r;
    }
    match extended::list_users(&state.pool).await {
        Ok(users) => (StatusCode::OK, Json(json!({ "users": users }))).into_response(),
        Err(e) => db_err("list_users", e),
    }
}

#[derive(Deserialize)]
struct InviteUserReq {
    name: String,
    email: String,
    #[serde(default = "default_member")]
    role: String,
    #[serde(default)]
    org: Option<String>,
}

fn default_member() -> String {
    "member".into()
}

async fn invite_user(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Json(req): Json<InviteUserReq>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let resolved_org = if let Some(ref org_ref) = req.org {
        let org_id = match admin::resolve_org_id(&state.pool, org_ref).await {
            Ok(o) => o,
            Err(e) => return json_error(StatusCode::NOT_FOUND, e.to_string()),
        };
        if let Err(r) = require_org_access(&state, &id, &org_id, true, true).await {
            return r;
        }
        Some(org_id)
    } else {
        if let Err(r) = require_global_admin(&id) {
            return r;
        }
        None
    };
    if !matches!(req.role.as_str(), "member" | "admin" | "owner") {
        return json_error(
            StatusCode::BAD_REQUEST,
            "role must be member, admin, or owner",
        );
    }
    let user_role = if id.admin {
        req.role.as_str()
    } else {
        "member"
    };
    let member_role = req.role.as_str();
    let uid = format!("usr_{}", Uuid::now_v7().simple());
    let created_at: String = match sqlx::query_scalar(
        r#"INSERT INTO "user" (id, name, email, email_verified, role)
           VALUES ($1, $2, $3, 0, $4) RETURNING created_at"#,
    )
    .bind(&uid)
    .bind(&req.name)
    .bind(&req.email)
    .bind(user_role)
    .fetch_one(&state.pool)
    .await
    {
        Ok(c) => c,
        Err(e) => return db_err("invite_user", e),
    };
    if let Some(ref org_id) = resolved_org {
        let member_id = format!("mem_{}", Uuid::now_v7().simple());
        let _ = sqlx::query(
            "INSERT INTO member (id, organization_id, user_id, role) \
             VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING",
        )
        .bind(&member_id)
        .bind(org_id)
        .bind(&uid)
        .bind(member_role)
        .execute(&state.pool)
        .await;
    }
    (
        StatusCode::CREATED,
        Json(UserSummary {
            id: uid,
            name: req.name,
            email: req.email,
            role: user_role.to_string(),
            status: "invited".into(),
            last_active_at: None,
            created_at,
        }),
    )
        .into_response()
}

#[derive(Deserialize)]
struct SetUserRoleReq {
    role: String,
}

async fn set_user_role(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Path(user_id): Path<String>,
    Json(req): Json<SetUserRoleReq>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    if let Err(r) = require_global_admin(&id) {
        return r;
    }
    let now = now_rfc3339();
    let res = match sqlx::query(r#"UPDATE "user" SET role = $2, updated_at = $3 WHERE id = $1"#)
        .bind(&user_id)
        .bind(&req.role)
        .bind(&now)
        .execute(&state.pool)
        .await
    {
        Ok(r) => r,
        Err(e) => return db_err("set_user_role", e),
    };
    if res.rows_affected() == 0 {
        return json_error(StatusCode::NOT_FOUND, "user not found");
    }
    let _ = sqlx::query("UPDATE member SET role = $2 WHERE user_id = $1")
        .bind(&user_id)
        .bind(&req.role)
        .execute(&state.pool)
        .await;
    (
        StatusCode::OK,
        Json(json!({ "user_id": user_id, "role": req.role })),
    )
        .into_response()
}

async fn delete_user(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Path(user_id): Path<String>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    if let Err(r) = require_global_admin(&id) {
        return r;
    }
    if let Err(e) = sqlx::query(r#"DELETE FROM "user" WHERE id = $1"#)
        .bind(&user_id)
        .execute(&state.pool)
        .await
    {
        return db_err("delete_user", e);
    }
    (StatusCode::OK, Json(json!({ "deleted": user_id }))).into_response()
}

// ---------- Node Groups ----------

async fn list_groups(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Query(q): Query<OrgFilterQuery>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let org_id = match resolve_optional_org_for_read(&state, &id, q.org.as_deref()).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    let rows = match extended::list_node_groups(&state.pool).await {
        Ok(r) => r,
        Err(e) => return db_err("list_groups", e),
    };
    let rows: Vec<_> = match org_id {
        Some(ref oid) => rows
            .into_iter()
            .filter(|g| &g.organization_id == oid)
            .collect(),
        None => {
            filter_by_org_or_network_access(&state, &id, rows, |g| {
                (Some(g.organization_id.clone()), Some(g.network_id))
            })
            .await
        }
    };
    (StatusCode::OK, Json(json!({ "groups": rows }))).into_response()
}

#[derive(Deserialize)]
struct CreateGroupReq {
    org: String,
    #[serde(default)]
    network: Option<Uuid>,
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    endpoints: Vec<String>,
}

async fn create_group(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Json(req): Json<CreateGroupReq>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let org_id = match admin::resolve_org_id(&state.pool, &req.org).await {
        Ok(o) => o,
        Err(e) => return json_error(StatusCode::NOT_FOUND, e.to_string()),
    };
    let net_id = match req.network {
        Some(net) => {
            if let Err(r) = verify_org_network(&state.pool, &org_id, net).await {
                return r;
            }
            if let Err(r) =
                require_network_access(&state, &id, &org_id, &net.to_string(), true, false).await
            {
                return r;
            }
            net
        }
        None => {
            if let Err(r) = require_org_access(&state, &id, &org_id, true, false).await {
                return r;
            }
            match extended::resolve_org_network(&state.pool, &org_id, None).await {
                Ok(n) => n,
                Err(e) => {
                    let msg = e.to_string();
                    let code = if msg.contains("not found") {
                        StatusCode::NOT_FOUND
                    } else {
                        StatusCode::BAD_REQUEST
                    };
                    return json_error(code, msg);
                }
            }
        }
    };
    for ep in &req.endpoints {
        if let Err(r) = verify_endpoint_in_network(&state.pool, &org_id, net_id, ep).await {
            return r;
        }
    }
    let gid = Uuid::now_v7();
    let gid_str = gid.to_string();
    let mut tx = match state.pool.begin().await {
        Ok(t) => t,
        Err(e) => return db_err("create_group_tx", e),
    };
    if let Err(e) = sqlx::query(
        "INSERT INTO node_groups (id, network_id, name, ha_enabled) VALUES ($1, $2, $3, 1)",
    )
    .bind(&gid_str)
    .bind(net_id.to_string())
    .bind(&req.name)
    .execute(&mut *tx)
    .await
    {
        return db_err("create_group", e);
    }
    for ep in &req.endpoints {
        if let Err(e) = sqlx::query(
            "INSERT INTO node_group_members (group_id, endpoint_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
        )
        .bind(&gid_str)
        .bind(ep)
        .execute(&mut *tx)
        .await
        {
            return db_err("create_group_member", e);
        }
    }
    if let Err(e) = tx.commit().await {
        return db_err("create_group_commit", e);
    }
    (
        StatusCode::CREATED,
        Json(NodeGroupSummary {
            id: gid,
            organization_id: org_id,
            network_id: net_id,
            name: req.name,
            description: req.description,
            endpoint_ids: req.endpoints,
        }),
    )
        .into_response()
}

async fn delete_group(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Path(gid): Path<Uuid>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let row: Option<(String, String)> = match sqlx::query_as(
        "SELECT n.organization_id, ng.network_id \
         FROM node_groups ng JOIN networks n ON n.id = ng.network_id WHERE ng.id = $1",
    )
    .bind(gid.to_string())
    .fetch_optional(&state.pool)
    .await
    {
        Ok(r) => r,
        Err(e) => return db_err("delete_group_lookup", e),
    };
    let Some((org_id, net_id)) = row else {
        return json_error(StatusCode::NOT_FOUND, "group not found");
    };
    if let Err(r) = require_network_access(&state, &id, &org_id, &net_id, true, false).await {
        return r;
    }
    if let Err(e) = sqlx::query("DELETE FROM node_groups WHERE id = $1")
        .bind(gid.to_string())
        .execute(&state.pool)
        .await
    {
        return db_err("delete_group", e);
    }
    (StatusCode::OK, Json(json!({ "deleted": gid }))).into_response()
}

// ---------- Roles ----------

async fn list_roles(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Query(q): Query<OrgFilterQuery>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let org_id = match resolve_optional_org_for_read(&state, &id, q.org.as_deref()).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    let rows = match extended::list_roles(&state.pool).await {
        Ok(r) => r,
        Err(e) => return db_err("list_roles", e),
    };
    let rows: Vec<_> = match org_id {
        Some(ref oid) => rows
            .into_iter()
            .filter(|r| &r.organization_id == oid)
            .collect(),
        None => filter_by_org_access(&state, &id, rows, |r| Some(r.organization_id.as_str())).await,
    };
    (StatusCode::OK, Json(json!({ "roles": rows }))).into_response()
}

#[derive(Deserialize)]
struct CreateRoleReq {
    org: String,
    name: String,
    #[serde(default = "default_position")]
    position: i32,
    #[serde(default)]
    permissions: Vec<String>,
}

fn default_position() -> i32 {
    50
}

async fn create_role(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Json(req): Json<CreateRoleReq>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let org_id = match admin::resolve_org_id(&state.pool, &req.org).await {
        Ok(o) => o,
        Err(e) => return json_error(StatusCode::NOT_FOUND, e.to_string()),
    };
    if let Err(r) = require_org_access(&state, &id, &org_id, true, true).await {
        return r;
    }
    let rid = format!("role_{}", Uuid::now_v7().simple());
    let perm_json = serde_json::to_string(&req.permissions).unwrap_or_else(|_| "[]".into());
    if let Err(e) = sqlx::query(
        "INSERT INTO organization_role (id, organization_id, role, permission, position) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(&rid)
    .bind(&org_id)
    .bind(&req.name)
    .bind(&perm_json)
    .bind(req.position)
    .execute(&state.pool)
    .await
    {
        return db_err("create_role", e);
    }
    (
        StatusCode::CREATED,
        Json(RoleSummary {
            id: rid,
            organization_id: org_id,
            name: req.name,
            position: req.position,
            permissions: req.permissions,
        }),
    )
        .into_response()
}

async fn delete_role(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Path(rid): Path<String>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let existing: Option<(String,)> =
        match sqlx::query_as("SELECT organization_id FROM organization_role WHERE id = $1")
            .bind(&rid)
            .fetch_optional(&state.pool)
            .await
        {
            Ok(r) => r,
            Err(e) => return db_err("delete_role_lookup", e),
        };
    let Some((org_id,)) = existing else {
        return json_error(StatusCode::NOT_FOUND, "role not found");
    };
    if let Err(r) = require_org_access(&state, &id, &org_id, true, true).await {
        return r;
    }
    if let Err(e) = sqlx::query("DELETE FROM organization_role WHERE id = $1")
        .bind(&rid)
        .execute(&state.pool)
        .await
    {
        return db_err("delete_role", e);
    }
    (StatusCode::OK, Json(json!({ "deleted": rid }))).into_response()
}

// ---------- API Keys ----------

async fn list_api_keys(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Query(q): Query<OrgFilterQuery>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let org_id = match resolve_optional_org_for_read(&state, &id, q.org.as_deref()).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    let rows = match extended::list_api_keys(&state.pool).await {
        Ok(r) => r,
        Err(e) => return db_err("list_api_keys", e),
    };
    let rows: Vec<_> = match org_id {
        Some(ref oid) => rows
            .into_iter()
            .filter(|k| &k.organization_id == oid)
            .collect(),
        None => filter_by_org_access(&state, &id, rows, |k| Some(k.organization_id.as_str())).await,
    };
    (StatusCode::OK, Json(json!({ "api_keys": rows }))).into_response()
}

#[derive(Deserialize)]
struct CreateApiKeyReq {
    org: String,
    name: String,
    #[serde(default)]
    scopes: Vec<String>,
    #[serde(default = "default_ttl_days")]
    ttl_days: i64,
}

fn default_ttl_days() -> i64 {
    90
}

async fn create_api_key(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Json(req): Json<CreateApiKeyReq>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let org_id = match admin::resolve_org_id(&state.pool, &req.org).await {
        Ok(o) => o,
        Err(e) => return json_error(StatusCode::NOT_FOUND, e.to_string()),
    };
    if let Err(r) = require_org_access(&state, &id, &org_id, true, true).await {
        return r;
    }
    let kid = Uuid::now_v7().to_string();
    let secret = admin::generate_secret_token("wk");
    let prefix: String = secret.chars().take(12).collect();
    let hashed = hash_token(&secret);
    let scopes_json = serde_json::to_string(&req.scopes).unwrap_or_else(|_| "[]".into());
    let expires_at = offset_rfc3339(req.ttl_days.max(1) * 86_400);
    let row: Result<ApiKeyRow, _> = sqlx::query_as(
        "INSERT INTO api_keys (id, organization_id, name, secret_prefix, hashed_secret, scopes, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7) \
         RETURNING id, organization_id, name, COALESCE(secret_prefix, '') AS prefix, scopes, \
                   expires_at, revoked_at, created_at",
    )
    .bind(&kid)
    .bind(&org_id)
    .bind(&req.name)
    .bind(&prefix)
    .bind(&hashed)
    .bind(&scopes_json)
    .bind(&expires_at)
    .fetch_one(&state.pool)
    .await;
    match row.and_then(|r| r.into_summary().map_err(|_| sqlx::Error::RowNotFound)) {
        Ok(k) => (
            StatusCode::CREATED,
            Json(json!({ "api_key": k, "secret": secret, "expires_at": k.expires_at })),
        )
            .into_response(),
        Err(e) => db_err("create_api_key", e),
    }
}

async fn revoke_api_key(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Path(kid): Path<Uuid>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let existing: Option<(String,)> =
        match sqlx::query_as("SELECT organization_id FROM api_keys WHERE id = $1")
            .bind(kid.to_string())
            .fetch_optional(&state.pool)
            .await
        {
            Ok(r) => r,
            Err(e) => return db_err("revoke_api_key_lookup", e),
        };
    let Some((org_id,)) = existing else {
        return json_error(StatusCode::NOT_FOUND, "api key not found");
    };
    if let Err(r) = require_org_access(&state, &id, &org_id, true, true).await {
        return r;
    }
    let now = now_rfc3339();
    if let Err(e) = sqlx::query("UPDATE api_keys SET revoked_at = $2 WHERE id = $1")
        .bind(kid.to_string())
        .bind(&now)
        .execute(&state.pool)
        .await
    {
        return db_err("revoke_api_key", e);
    }
    (StatusCode::OK, Json(json!({ "revoked": kid }))).into_response()
}

// ---------- Devices ----------

async fn list_devices(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Query(q): Query<OrgFilterQuery>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let org_id = match resolve_optional_org_for_read(&state, &id, q.org.as_deref()).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    let mut rows = match admin::list_devices(&state.pool, org_id.as_deref()).await {
        Ok(r) => r,
        Err(e) => return db_err("list_devices", e),
    };
    if let Err(e) = extended::enrich_devices(&state.pool, &mut rows).await {
        return db_err("enrich_devices", e);
    }
    let filtered = filter_by_org_or_network_access(&state, &id, rows, |d| {
        (Some(d.organization_id.clone()), d.network_id)
    })
    .await;
    (StatusCode::OK, Json(json!({ "devices": filtered }))).into_response()
}

#[derive(Deserialize)]
struct RegisterDeviceReq {
    endpoint_id: String,
    organization_id: String,
    network_id: Uuid,
    hostname: String,
    #[serde(default)]
    os: String,
    #[serde(default)]
    agent_version: String,
    #[serde(default = "default_sdk_type")]
    device_type: String,
    #[serde(default)]
    metadata: Option<Value>,
    #[serde(default)]
    labels: Option<HashMap<String, String>>,
    #[serde(default)]
    expires_in: Option<String>,
}

fn default_sdk_type() -> String {
    "sdk".into()
}

async fn register_device(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Json(req): Json<RegisterDeviceReq>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let org_id = match admin::resolve_org_id(&state.pool, &req.organization_id).await {
        Ok(o) => o,
        Err(_) => req.organization_id.clone(),
    };
    if let Err(r) = require_network_access(
        &state,
        &id,
        &org_id,
        &req.network_id.to_string(),
        true,
        false,
    )
    .await
    {
        return r;
    }
    let expires_in = match crate::server::control::device_handlers::resolve_expires_in_input(
        req.expires_in.as_deref(),
    ) {
        Ok(v) => v,
        Err(msg) => return json_error(StatusCode::BAD_REQUEST, msg),
    };
    let outcome = crate::server::control::register::register_device(
        &state.pool,
        &state.policy_key,
        &state.audit,
        crate::server::control::register::RegisterDeviceParams {
            endpoint_id: req.endpoint_id,
            organization_id: org_id,
            network_id: req.network_id,
            hostname: req.hostname,
            os: req.os,
            agent_version: req.agent_version,
            device_type: req.device_type,
            metadata: req.metadata,
            labels: req.labels,
            expires_in,
            public_ip: None,
            membership_status: "active".into(),
            enrollment_token_hash: None,
        },
    )
    .await;
    match outcome {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err((c, m)) => json_error(c, m),
    }
}

async fn approve_device(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Path(endpoint_id): Path<String>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    if let Err(r) = require_endpoint_access(&state, &id, &endpoint_id, true).await {
        return r;
    }
    match sqlx::query(
        "UPDATE network_memberships SET status = 'active' \
         WHERE endpoint_id = $1 AND status <> 'active'",
    )
    .bind(&endpoint_id)
    .execute(&state.pool)
    .await
    {
        Ok(res) => (
            StatusCode::OK,
            Json(json!({
                "endpoint_id": endpoint_id,
                "status": "active",
                "updated": res.rows_affected(),
            })),
        )
            .into_response(),
        Err(e) => db_err("approve_device", e),
    }
}

async fn suspend_device(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Path(endpoint_id): Path<String>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    if let Err(r) = require_endpoint_access(&state, &id, &endpoint_id, true).await {
        return r;
    }
    match sqlx::query("UPDATE network_memberships SET status = 'suspended' WHERE endpoint_id = $1")
        .bind(&endpoint_id)
        .execute(&state.pool)
        .await
    {
        Ok(res) => (
            StatusCode::OK,
            Json(json!({
                "endpoint_id": endpoint_id,
                "status": "suspended",
                "updated": res.rows_affected(),
            })),
        )
            .into_response(),
        Err(e) => db_err("suspend_device", e),
    }
}

async fn delete_device(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Path(endpoint_id): Path<String>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    if let Err(r) = require_endpoint_access(&state, &id, &endpoint_id, true).await {
        return r;
    }
    if let Err(e) = sqlx::query("DELETE FROM devices WHERE endpoint_id = $1")
        .bind(&endpoint_id)
        .execute(&state.pool)
        .await
    {
        return db_err("delete_device", e);
    }
    (StatusCode::OK, Json(json!({ "deleted": endpoint_id }))).into_response()
}

#[derive(Deserialize)]
struct ExitNodeReq {
    enabled: bool,
}

async fn set_device_exit_node(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Path(endpoint_id): Path<String>,
    Json(req): Json<ExitNodeReq>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    if let Err(r) = require_endpoint_access(&state, &id, &endpoint_id, true).await {
        return r;
    }
    let (_org_id, net_id) = match extended::resolve_device_context(&state.pool, &endpoint_id).await
    {
        Ok(v) => v,
        Err(e) => return json_error(StatusCode::NOT_FOUND, e.to_string()),
    };
    let now = now_rfc3339();
    if let Err(e) = sqlx::query(
        "INSERT INTO exit_node_config (endpoint_id, network_id, enabled) \
         VALUES ($1, $2, $3) \
         ON CONFLICT (endpoint_id) DO UPDATE SET enabled = EXCLUDED.enabled, updated_at = $4",
    )
    .bind(&endpoint_id)
    .bind(net_id.to_string())
    .bind(req.enabled)
    .bind(&now)
    .execute(&state.pool)
    .await
    {
        return db_err("set_device_exit_node", e);
    }
    (
        StatusCode::OK,
        Json(json!({ "endpoint_id": endpoint_id, "exit_node": req.enabled })),
    )
        .into_response()
}

#[derive(Deserialize)]
struct SendConsentReq {
    mode: String,
    #[serde(default)]
    inbox_path: Option<String>,
    #[serde(default)]
    pin_blobs: bool,
}

async fn set_device_send_consent(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Path(endpoint_id): Path<String>,
    Json(req): Json<SendConsentReq>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    if let Err(r) = require_endpoint_access(&state, &id, &endpoint_id, true).await {
        return r;
    }
    if !matches!(req.mode.as_str(), "auto_accept" | "prompt" | "deny") {
        return json_error(StatusCode::BAD_REQUEST, "invalid consent mode");
    }
    let org_id: String =
        match sqlx::query_scalar("SELECT organization_id FROM devices WHERE endpoint_id = $1")
            .bind(&endpoint_id)
            .fetch_optional(&state.pool)
            .await
        {
            Ok(Some(o)) => o,
            Ok(None) => return json_error(StatusCode::NOT_FOUND, "device not found"),
            Err(e) => return db_err("set_device_send_consent_lookup", e),
        };
    let now = now_rfc3339();
    if let Err(e) = sqlx::query(
        "INSERT INTO endpoint_send_settings (endpoint_id, organization_id, consent_mode) \
         VALUES ($1, $2, $3) \
         ON CONFLICT (endpoint_id) DO UPDATE SET consent_mode = EXCLUDED.consent_mode, updated_at = $4",
    )
    .bind(&endpoint_id)
    .bind(&org_id)
    .bind(&req.mode)
    .bind(&now)
    .execute(&state.pool)
    .await
    {
        return db_err("set_device_send_consent", e);
    }
    state
        .ws_hub
        .push_to(
            &endpoint_id,
            crate::server::common::ws::ServerMsg::SetSendConsent {
                mode: req.mode.clone(),
                inbox_path: req.inbox_path,
                pin_blobs: req.pin_blobs,
            },
        )
        .await;
    (
        StatusCode::OK,
        Json(json!({ "endpoint_id": endpoint_id, "consent_mode": req.mode })),
    )
        .into_response()
}

async fn get_device_labels(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Path(endpoint_id): Path<String>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    if let Err(r) = require_endpoint_access(&state, &id, &endpoint_id, false).await {
        return r;
    }
    let raw: Option<String> =
        match sqlx::query_scalar("SELECT labels FROM devices WHERE endpoint_id = $1")
            .bind(&endpoint_id)
            .fetch_optional(&state.pool)
            .await
        {
            Ok(r) => r,
            Err(e) => return db_err("get_device_labels", e),
        };
    let Some(raw) = raw else {
        return json_error(StatusCode::NOT_FOUND, "device not found");
    };
    let labels: Value = serde_json::from_str(&raw).unwrap_or_else(|_| json!({}));
    (
        StatusCode::OK,
        Json(json!({ "endpoint_id": endpoint_id, "labels": labels })),
    )
        .into_response()
}

#[derive(Deserialize)]
struct SetLabelReq {
    key: String,
    value: String,
}

async fn set_device_label(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Path(endpoint_id): Path<String>,
    Json(req): Json<SetLabelReq>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    if let Err(r) = require_endpoint_access(&state, &id, &endpoint_id, true).await {
        return r;
    }
    let mut tx = match state.pool.begin().await {
        Ok(t) => t,
        Err(e) => return db_err("set_device_label_tx", e),
    };
    let existing: Option<(String,)> =
        match sqlx::query_as("SELECT labels FROM devices WHERE endpoint_id = $1")
            .bind(&endpoint_id)
            .fetch_optional(&mut *tx)
            .await
        {
            Ok(r) => r,
            Err(e) => return db_err("set_device_label_lookup", e),
        };
    let Some((raw,)) = existing else {
        return json_error(StatusCode::NOT_FOUND, "device not found");
    };
    let mut map = serde_json::from_str::<serde_json::Map<String, Value>>(&raw).unwrap_or_default();
    map.insert(req.key.clone(), Value::String(req.value.clone()));
    let updated = serde_json::to_string(&map).unwrap_or_else(|_| "{}".into());
    if let Err(e) = sqlx::query("UPDATE devices SET labels = $2 WHERE endpoint_id = $1")
        .bind(&endpoint_id)
        .bind(&updated)
        .execute(&mut *tx)
        .await
    {
        return db_err("set_device_label", e);
    }
    if let Err(e) = tx.commit().await {
        return db_err("set_device_label_commit", e);
    }
    (
        StatusCode::OK,
        Json(json!({ "endpoint_id": endpoint_id, "key": req.key, "value": req.value })),
    )
        .into_response()
}

async fn delete_device_label(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Path((endpoint_id, key)): Path<(String, String)>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    if let Err(r) = require_endpoint_access(&state, &id, &endpoint_id, true).await {
        return r;
    }
    let mut tx = match state.pool.begin().await {
        Ok(t) => t,
        Err(e) => return db_err("delete_device_label_tx", e),
    };
    let existing: Option<(String,)> =
        match sqlx::query_as("SELECT labels FROM devices WHERE endpoint_id = $1")
            .bind(&endpoint_id)
            .fetch_optional(&mut *tx)
            .await
        {
            Ok(r) => r,
            Err(e) => return db_err("delete_device_label_lookup", e),
        };
    let Some((raw,)) = existing else {
        return json_error(StatusCode::NOT_FOUND, "device not found");
    };
    let mut map = serde_json::from_str::<serde_json::Map<String, Value>>(&raw).unwrap_or_default();
    map.remove(&key);
    let updated = serde_json::to_string(&map).unwrap_or_else(|_| "{}".into());
    if let Err(e) = sqlx::query("UPDATE devices SET labels = $2 WHERE endpoint_id = $1")
        .bind(&endpoint_id)
        .bind(&updated)
        .execute(&mut *tx)
        .await
    {
        return db_err("delete_device_label", e);
    }
    if let Err(e) = tx.commit().await {
        return db_err("delete_device_label_commit", e);
    }
    (
        StatusCode::OK,
        Json(json!({ "endpoint_id": endpoint_id, "deleted_key": key })),
    )
        .into_response()
}

async fn get_device_tags(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Path(endpoint_id): Path<String>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    if let Err(r) = require_endpoint_access(&state, &id, &endpoint_id, false).await {
        return r;
    }
    let tags: Vec<String> = match sqlx::query_scalar(
        "SELECT tag FROM device_tags WHERE endpoint_id = $1 ORDER BY tag ASC",
    )
    .bind(&endpoint_id)
    .fetch_all(&state.pool)
    .await
    {
        Ok(t) => t,
        Err(e) => return db_err("get_device_tags", e),
    };
    (
        StatusCode::OK,
        Json(json!({ "endpoint_id": endpoint_id, "tags": tags })),
    )
        .into_response()
}

#[derive(Deserialize)]
struct DeviceTagReq {
    tag: String,
}

async fn add_device_tag(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Path(endpoint_id): Path<String>,
    Json(req): Json<DeviceTagReq>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    if let Err(r) = require_endpoint_access(&state, &id, &endpoint_id, true).await {
        return r;
    }
    if let Err(e) = sqlx::query(
        "INSERT INTO device_tags (endpoint_id, tag) VALUES ($1, $2) ON CONFLICT DO NOTHING",
    )
    .bind(&endpoint_id)
    .bind(&req.tag)
    .execute(&state.pool)
    .await
    {
        return db_err("add_device_tag", e);
    }
    (
        StatusCode::OK,
        Json(json!({ "endpoint_id": endpoint_id, "tag": req.tag, "added": true })),
    )
        .into_response()
}

async fn remove_device_tag(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Path((endpoint_id, tag)): Path<(String, String)>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    if let Err(r) = require_endpoint_access(&state, &id, &endpoint_id, true).await {
        return r;
    }
    if let Err(e) = sqlx::query("DELETE FROM device_tags WHERE endpoint_id = $1 AND tag = $2")
        .bind(&endpoint_id)
        .bind(&tag)
        .execute(&state.pool)
        .await
    {
        return db_err("remove_device_tag", e);
    }
    (
        StatusCode::OK,
        Json(json!({ "endpoint_id": endpoint_id, "tag": tag, "removed": true })),
    )
        .into_response()
}

#[derive(Deserialize)]
struct DeviceExpiryReq {
    #[serde(alias = "expires_in")]
    duration: String,
}

async fn set_device_expiry(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Path(endpoint_id): Path<String>,
    Json(req): Json<DeviceExpiryReq>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    if let Err(r) = require_endpoint_access(&state, &id, &endpoint_id, true).await {
        return r;
    }
    let ttl_seconds = match crate::server::control::device_handlers::resolve_expires_in_input(Some(
        req.duration.as_str(),
    )) {
        Ok(v) => v,
        Err(msg) => return json_error(StatusCode::BAD_REQUEST, msg),
    };
    if let Err(e) = sqlx::query(
        "UPDATE devices SET inactivity_ttl = $2, expired_at = NULL WHERE endpoint_id = $1",
    )
    .bind(&endpoint_id)
    .bind(ttl_seconds)
    .execute(&state.pool)
    .await
    {
        return db_err("set_device_expiry", e);
    }
    (
        StatusCode::OK,
        Json(json!({ "endpoint_id": endpoint_id, "inactivity_ttl": ttl_seconds })),
    )
        .into_response()
}

// ---------- Org Tag Definitions ----------

async fn list_tags(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Query(q): Query<OrgFilterQuery>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let org_id = match resolve_optional_org_for_read(&state, &id, q.org.as_deref()).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    let rows = match extended::list_tags(&state.pool).await {
        Ok(r) => r,
        Err(e) => return db_err("list_tags", e),
    };
    let rows: Vec<_> = match org_id {
        Some(ref oid) => rows
            .into_iter()
            .filter(|t| &t.organization_id == oid)
            .collect(),
        None => filter_by_org_access(&state, &id, rows, |t| Some(t.organization_id.as_str())).await,
    };
    (StatusCode::OK, Json(json!({ "tags": rows }))).into_response()
}

#[derive(Deserialize)]
struct CreateTagReq {
    org: String,
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    auto_approve: bool,
}

async fn create_tag(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Json(req): Json<CreateTagReq>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let org_id = match admin::resolve_org_id(&state.pool, &req.org).await {
        Ok(o) => o,
        Err(e) => return json_error(StatusCode::NOT_FOUND, e.to_string()),
    };
    if let Err(r) = require_org_access(&state, &id, &org_id, true, false).await {
        return r;
    }
    let meta = serde_json::to_string(&json!({
        "description": req.description,
        "auto_approve": req.auto_approve,
    }))
    .unwrap_or_else(|_| "{}".into());
    let tid = Uuid::now_v7();
    let created_at: String = match sqlx::query_scalar(
        "INSERT INTO tag_definitions (id, organization_id, name, owners) \
         VALUES ($1, $2, $3, $4) RETURNING created_at",
    )
    .bind(tid.to_string())
    .bind(&org_id)
    .bind(&req.name)
    .bind(&meta)
    .fetch_one(&state.pool)
    .await
    {
        Ok(c) => c,
        Err(e) => return db_err("create_tag", e),
    };
    (
        StatusCode::CREATED,
        Json(TagDefinitionSummary {
            id: tid,
            organization_id: org_id,
            name: req.name,
            description: req.description,
            auto_approve: req.auto_approve,
            created_at,
        }),
    )
        .into_response()
}

async fn delete_tag(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Path(tid): Path<Uuid>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let existing: Option<(String,)> =
        match sqlx::query_as("SELECT organization_id FROM tag_definitions WHERE id = $1")
            .bind(tid.to_string())
            .fetch_optional(&state.pool)
            .await
        {
            Ok(r) => r,
            Err(e) => return db_err("delete_tag_lookup", e),
        };
    let Some((org_id,)) = existing else {
        return json_error(StatusCode::NOT_FOUND, "tag not found");
    };
    if let Err(r) = require_org_access(&state, &id, &org_id, true, false).await {
        return r;
    }
    if let Err(e) = sqlx::query("DELETE FROM tag_definitions WHERE id = $1")
        .bind(tid.to_string())
        .execute(&state.pool)
        .await
    {
        return db_err("delete_tag", e);
    }
    (StatusCode::OK, Json(json!({ "deleted": tid }))).into_response()
}

// ---------- Enrollment Tokens ----------

#[derive(Deserialize)]
struct EnrollTokenQuery {
    #[serde(default)]
    network: Option<Uuid>,
}

async fn list_enroll_tokens(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Query(q): Query<EnrollTokenQuery>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    if let Some(net_id) = q.network {
        let org: Option<(String,)> =
            match sqlx::query_as("SELECT organization_id FROM networks WHERE id = $1")
                .bind(net_id.to_string())
                .fetch_optional(&state.pool)
                .await
            {
                Ok(r) => r,
                Err(e) => return db_err("list_enroll_tokens_net", e),
            };
        let Some((org_id,)) = org else {
            return json_error(StatusCode::NOT_FOUND, "network not found");
        };
        if let Err(r) =
            require_network_access(&state, &id, &org_id, &net_id.to_string(), false, false).await
        {
            return r;
        }
    } else if !id.has_any_read_access() {
        return json_error(StatusCode::FORBIDDEN, "insufficient WarpAccess permissions");
    }
    let rows = match admin::list_tokens(&state.pool, q.network).await {
        Ok(r) => r,
        Err(e) => return db_err("list_enroll_tokens", e),
    };
    let filtered = filter_by_org_or_network_access(&state, &id, rows, |t| {
        (Some(t.organization_id.clone()), Some(t.network_id))
    })
    .await;
    (
        StatusCode::OK,
        Json(json!({ "enrollment_tokens": filtered })),
    )
        .into_response()
}

#[derive(Deserialize)]
struct CreateEnrollTokenReq {
    network: Uuid,
    #[serde(default = "default_ttl_mins")]
    ttl_minutes: i64,
    #[serde(default)]
    tags: Vec<String>,
}

fn default_ttl_mins() -> i64 {
    60
}

async fn create_enroll_token(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Json(req): Json<CreateEnrollTokenReq>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let org_id: String =
        match sqlx::query_scalar("SELECT organization_id FROM networks WHERE id = $1")
            .bind(req.network.to_string())
            .fetch_optional(&state.pool)
            .await
        {
            Ok(Some(o)) => o,
            Ok(None) => return json_error(StatusCode::NOT_FOUND, "network not found"),
            Err(e) => return db_err("create_enroll_token_net", e),
        };
    if let Err(r) =
        require_network_access(&state, &id, &org_id, &req.network.to_string(), true, false).await
    {
        return r;
    }
    if let Err(e) = admin::ensure_system_user(&state.pool).await {
        return db_err("ensure_system_user", e);
    }
    let raw = admin::generate_secret_token("wt");
    let token_hash = hash_token(&raw);
    let expires_at = offset_rfc3339(req.ttl_minutes.max(1) * 60);
    let tags_json = serde_json::to_string(&req.tags).unwrap_or_else(|_| "[]".into());
    if let Err(e) = sqlx::query(
        "INSERT INTO enrollment_tokens (token_hash, organization_id, network_id, created_by, tags, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(&token_hash)
    .bind(&org_id)
    .bind(req.network.to_string())
    .bind(admin::SYSTEM_USER_ID)
    .bind(&tags_json)
    .bind(&expires_at)
    .execute(&state.pool)
    .await
    {
        return db_err("create_enroll_token", e);
    }
    (
        StatusCode::CREATED,
        Json(json!({
            "token": raw,
            "token_hash": token_hash,
            "network_id": req.network,
            "organization_id": org_id,
            "tags": req.tags,
            "expires_at": expires_at,
        })),
    )
        .into_response()
}

async fn revoke_enroll_token(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Path(token_hash): Path<String>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    if let Err(e) = admin::validate_enroll_token_hash_prefix(&token_hash) {
        return json_error(StatusCode::BAD_REQUEST, e.to_string());
    }
    let normalized = token_hash.to_ascii_lowercase();
    let matches: Vec<(String, String, String)> = match sqlx::query_as(
        "SELECT token_hash, organization_id, network_id FROM enrollment_tokens WHERE token_hash LIKE $1",
    )
    .bind(format!("{normalized}%"))
    .fetch_all(&state.pool)
    .await
    {
        Ok(r) => r,
        Err(e) => return db_err("revoke_enroll_token_lookup", e),
    };
    if matches.is_empty() {
        return json_error(StatusCode::NOT_FOUND, "enrollment token not found");
    }
    for (_, org_id, net_id) in &matches {
        if let Err(r) = require_network_access(&state, &id, org_id, net_id, true, false).await {
            return r;
        }
    }
    let res = match sqlx::query("DELETE FROM enrollment_tokens WHERE token_hash LIKE $1")
        .bind(format!("{normalized}%"))
        .execute(&state.pool)
        .await
    {
        Ok(r) => r,
        Err(e) => return db_err("revoke_enroll_token", e),
    };
    (
        StatusCode::OK,
        Json(json!({ "revoked": res.rows_affected() })),
    )
        .into_response()
}

// ---------- Posture ----------

async fn list_posture_rules(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Query(q): Query<OrgFilterQuery>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let org_id = match resolve_optional_org_for_read(&state, &id, q.org.as_deref()).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    let rows = match extended::list_posture_definitions(&state.pool).await {
        Ok(r) => r,
        Err(e) => return db_err("list_posture_rules", e),
    };
    let rows: Vec<_> = match org_id {
        Some(ref oid) => rows
            .into_iter()
            .filter(|p| &p.organization_id == oid)
            .collect(),
        None => {
            filter_by_org_or_network_access(&state, &id, rows, |p| {
                (Some(p.organization_id.clone()), p.network_id)
            })
            .await
        }
    };
    (StatusCode::OK, Json(json!({ "posture_rules": rows }))).into_response()
}

#[derive(Deserialize)]
struct CreatePostureRuleReq {
    org: String,
    #[serde(default)]
    network: Option<Uuid>,
    name: String,
    expression: String,
    #[serde(default = "default_warn")]
    enforcement: String,
    #[serde(default)]
    remediation: String,
}

fn default_warn() -> String {
    "warn".into()
}

async fn create_posture_rule(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Json(req): Json<CreatePostureRuleReq>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let org_id = match admin::resolve_org_id(&state.pool, &req.org).await {
        Ok(o) => o,
        Err(e) => return json_error(StatusCode::NOT_FOUND, e.to_string()),
    };
    if let Some(net) = req.network {
        if let Err(r) = verify_org_network(&state.pool, &org_id, net).await {
            return r;
        }
        if let Err(r) =
            require_network_access(&state, &id, &org_id, &net.to_string(), true, false).await
        {
            return r;
        }
    } else if let Err(r) = require_org_access(&state, &id, &org_id, true, false).await {
        return r;
    }
    let assertions = serde_json::to_string(&json!({
        "expression": req.expression,
        "enforcement": req.enforcement,
        "remediation": req.remediation,
        "enabled": true,
    }))
    .unwrap_or_else(|_| "{}".into());
    let pid = Uuid::now_v7();
    if let Err(e) = sqlx::query(
        "INSERT INTO posture_definitions (id, organization_id, network_id, name, description, assertions) \
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(pid.to_string())
    .bind(&org_id)
    .bind(req.network.map(|n| n.to_string()))
    .bind(&req.name)
    .bind(&req.remediation)
    .bind(&assertions)
    .execute(&state.pool)
    .await
    {
        return db_err("create_posture_rule", e);
    }
    (
        StatusCode::CREATED,
        Json(PostureDefinitionSummary {
            id: pid,
            organization_id: org_id,
            network_id: req.network,
            name: req.name,
            expression: req.expression,
            enforcement: req.enforcement,
            remediation: req.remediation,
            enabled: true,
        }),
    )
        .into_response()
}

async fn delete_posture_rule(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Path(pid): Path<Uuid>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let existing: Option<(String, Option<String>)> = match sqlx::query_as(
        "SELECT organization_id, network_id FROM posture_definitions WHERE id = $1",
    )
    .bind(pid.to_string())
    .fetch_optional(&state.pool)
    .await
    {
        Ok(r) => r,
        Err(e) => return db_err("delete_posture_rule_lookup", e),
    };
    let Some((org_id, net_id)) = existing else {
        return json_error(StatusCode::NOT_FOUND, "posture rule not found");
    };
    if let Some(ref net) = net_id {
        if let Err(r) = require_network_access(&state, &id, &org_id, net, true, false).await {
            return r;
        }
    } else if let Err(r) = require_org_access(&state, &id, &org_id, true, false).await {
        return r;
    }
    if let Err(e) = sqlx::query("DELETE FROM posture_definitions WHERE id = $1")
        .bind(pid.to_string())
        .execute(&state.pool)
        .await
    {
        return db_err("delete_posture_rule", e);
    }
    (StatusCode::OK, Json(json!({ "deleted": pid }))).into_response()
}

#[derive(Deserialize)]
struct PostureEnforcementReq {
    mode: String,
    #[serde(default)]
    org: Option<String>,
}

async fn set_posture_enforcement(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Json(req): Json<PostureEnforcementReq>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    if !matches!(req.mode.as_str(), "monitor" | "warn" | "enforce") {
        return json_error(
            StatusCode::BAD_REQUEST,
            "posture enforcement mode must be monitor, warn, or enforce",
        );
    }
    let org_ids: Vec<String> = match req.org {
        Some(ref o) => {
            let oid = match admin::resolve_org_id(&state.pool, o).await {
                Ok(oid) => oid,
                Err(e) => return json_error(StatusCode::NOT_FOUND, e.to_string()),
            };
            if let Err(r) = require_org_access(&state, &id, &oid, true, false).await {
                return r;
            }
            vec![oid]
        }
        None => {
            if let Err(r) = require_global_admin(&id) {
                return r;
            }
            match sqlx::query_scalar::<_, String>(
                "SELECT id FROM organization WHERE deleted_at IS NULL",
            )
            .fetch_all(&state.pool)
            .await
            {
                Ok(v) => v,
                Err(e) => return db_err("posture_enforcement_orgs", e),
            }
        }
    };
    let now = now_rfc3339();
    for oid in &org_ids {
        let updated = match sqlx::query(
            "UPDATE posture_org_settings SET mode = $2, updated_at = $3 \
             WHERE organization_id = $1 AND network_id IS NULL",
        )
        .bind(oid)
        .bind(&req.mode)
        .bind(&now)
        .execute(&state.pool)
        .await
        {
            Ok(r) => r,
            Err(e) => return db_err("posture_enforcement_update", e),
        };
        if updated.rows_affected() == 0 {
            let sid = Uuid::now_v7().to_string();
            if let Err(e) = sqlx::query(
                "INSERT INTO posture_org_settings (id, organization_id, mode, updated_at) \
                 VALUES ($1, $2, $3, $4)",
            )
            .bind(&sid)
            .bind(oid)
            .bind(&req.mode)
            .bind(&now)
            .execute(&state.pool)
            .await
            {
                return db_err("posture_enforcement_insert", e);
            }
        }
    }
    (
        StatusCode::OK,
        Json(json!({ "mode": req.mode, "organizations": org_ids.len() })),
    )
        .into_response()
}

#[derive(Deserialize)]
struct EndpointQuery {
    endpoint_id: String,
}

async fn get_posture_attributes(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Query(q): Query<EndpointQuery>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    if let Err(r) = require_endpoint_access(&state, &id, &q.endpoint_id, false).await {
        return r;
    }
    match crate::server::control::posture::load_device_attributes(&state.pool, &q.endpoint_id).await
    {
        Ok(attrs) => (
            StatusCode::OK,
            Json(crate::server::control::posture::json_attributes(&attrs)),
        )
            .into_response(),
        Err(e) => db_err("get_posture_attributes", e),
    }
}

#[derive(Deserialize)]
struct EndpointIdReq {
    endpoint_id: String,
}

async fn posture_recheck(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Json(req): Json<EndpointIdReq>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    if let Err(r) = require_endpoint_access(&state, &id, &req.endpoint_id, true).await {
        return r;
    }
    crate::server::control::posture::request_posture_recheck(&state.ws_hub, &req.endpoint_id).await;
    (
        StatusCode::OK,
        Json(json!({ "ok": true, "endpoint_id": req.endpoint_id })),
    )
        .into_response()
}

async fn list_posture_evaluations(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    if !id.has_any_read_access() {
        return json_error(StatusCode::FORBIDDEN, "insufficient WarpAccess permissions");
    }
    match extended::list_posture_evaluations(&state.pool).await {
        Ok(evals) => {
            let mut out = Vec::new();
            for ev in evals {
                if id.admin
                    || require_endpoint_access(&state, &id, &ev.endpoint_id, false)
                        .await
                        .is_ok()
                {
                    out.push(ev);
                }
            }
            (StatusCode::OK, Json(json!({ "evaluations": out }))).into_response()
        }
        Err(e) => db_err("list_posture_evaluations", e),
    }
}

// ---------- Edges ----------

async fn list_edges(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Query(q): Query<OrgFilterQuery>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let org_id = match resolve_optional_org_for_read(&state, &id, q.org.as_deref()).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    let rows = match admin::list_edges(&state.pool, org_id.as_deref()).await {
        Ok(r) => r,
        Err(e) => return db_err("list_edges", e),
    };
    let filtered =
        filter_by_org_access(&state, &id, rows, |e| Some(e.organization_id.as_str())).await;
    (StatusCode::OK, Json(json!({ "edges": filtered }))).into_response()
}

#[derive(Deserialize)]
struct CreateEdgeReq {
    org: String,
    name: String,
    domain: String,
    #[serde(default = "default_unknown")]
    region: String,
    #[serde(default = "default_cap")]
    capacity_limit: i32,
    #[serde(default = "default_ttl_mins")]
    token_ttl_minutes: i64,
}

fn default_unknown() -> String {
    "unknown".into()
}
fn default_cap() -> i32 {
    100
}

async fn create_edge(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Json(req): Json<CreateEdgeReq>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let org_id = match admin::resolve_org_id(&state.pool, &req.org).await {
        Ok(o) => o,
        Err(e) => return json_error(StatusCode::NOT_FOUND, e.to_string()),
    };
    if let Err(r) = require_org_access(&state, &id, &org_id, true, false).await {
        return r;
    }
    if let Err(e) = admin::ensure_system_user(&state.pool).await {
        return db_err("ensure_system_user", e);
    }
    let eid = Uuid::now_v7().to_string();
    let row: EdgeRow = match sqlx::query_as(
        "INSERT INTO edges (id, organization_id, name, kind, region, domain, capacity_limit) \
         VALUES ($1, $2, $3, 'self_hosted', $4, $5, $6) \
         RETURNING id, organization_id, name, kind, region, domain, public_ip, \
                   capacity_limit, active_tunnels, status, last_heartbeat_at, created_at",
    )
    .bind(&eid)
    .bind(&org_id)
    .bind(&req.name)
    .bind(&req.region)
    .bind(&req.domain)
    .bind(req.capacity_limit)
    .fetch_one(&state.pool)
    .await
    {
        Ok(r) => r,
        Err(e) => return db_err("create_edge", e),
    };
    let edge = match row.into_summary() {
        Ok(e) => e,
        Err(e) => return db_err("create_edge_summary", e),
    };
    let tok =
        match admin::issue_edge_token(&state.pool, &org_id, edge.id, req.token_ttl_minutes).await {
            Ok(t) => t,
            Err(e) => return db_err("issue_edge_token", e),
        };
    (
        StatusCode::CREATED,
        Json(json!({
            "edge": edge,
            "registration_token": tok.token,
            "token_hash": tok.token_hash,
            "expires_at": tok.expires_at,
        })),
    )
        .into_response()
}

#[derive(Deserialize, Default)]
struct TtlMinsReq {
    #[serde(default = "default_ttl_mins")]
    ttl_minutes: i64,
}

async fn issue_edge_token(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Path(edge_id): Path<Uuid>,
    body: Option<Json<TtlMinsReq>>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let org_id: String = match sqlx::query_scalar("SELECT organization_id FROM edges WHERE id = $1")
        .bind(edge_id.to_string())
        .fetch_optional(&state.pool)
        .await
    {
        Ok(Some(o)) => o,
        Ok(None) => return json_error(StatusCode::NOT_FOUND, "edge not found"),
        Err(e) => return db_err("issue_edge_token_lookup", e),
    };
    if let Err(r) = require_org_access(&state, &id, &org_id, true, false).await {
        return r;
    }
    if let Err(e) = admin::ensure_system_user(&state.pool).await {
        return db_err("ensure_system_user", e);
    }
    let ttl = body.map(|Json(v)| v.ttl_minutes).unwrap_or(60);
    match admin::issue_edge_token(&state.pool, &org_id, edge_id, ttl).await {
        Ok(tok) => (StatusCode::OK, Json(tok)).into_response(),
        Err(e) => db_err("issue_edge_token", e),
    }
}

async fn delete_edge(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Path(edge_id): Path<Uuid>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let existing: Option<(String,)> =
        match sqlx::query_as("SELECT organization_id FROM edges WHERE id = $1")
            .bind(edge_id.to_string())
            .fetch_optional(&state.pool)
            .await
        {
            Ok(r) => r,
            Err(e) => return db_err("delete_edge_lookup", e),
        };
    let Some((org_id,)) = existing else {
        return json_error(StatusCode::NOT_FOUND, "edge not found");
    };
    if let Err(r) = require_org_access(&state, &id, &org_id, true, false).await {
        return r;
    }
    if let Err(e) = sqlx::query("DELETE FROM edges WHERE id = $1")
        .bind(edge_id.to_string())
        .execute(&state.pool)
        .await
    {
        return db_err("delete_edge", e);
    }
    (StatusCode::OK, Json(json!({ "deleted": edge_id }))).into_response()
}

// ---------- Relays ----------

async fn list_relays(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Query(q): Query<OrgFilterQuery>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let org_id = match resolve_optional_org_for_read(&state, &id, q.org.as_deref()).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    let rows = match admin::list_relays(&state.pool, org_id.as_deref()).await {
        Ok(r) => r,
        Err(e) => return db_err("list_relays", e),
    };
    let filtered = filter_by_org_access(&state, &id, rows, |r| r.organization_id.as_deref()).await;
    (StatusCode::OK, Json(json!({ "relays": filtered }))).into_response()
}

#[derive(Deserialize)]
struct CreateRelayReq {
    #[serde(default)]
    org: Option<String>,
    name: String,
    url: String,
    #[serde(default = "default_unknown")]
    region: String,
    #[serde(default = "default_ttl_mins")]
    token_ttl_minutes: i64,
}

async fn create_relay(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Json(req): Json<CreateRelayReq>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let org_id = match req.org {
        Some(ref o) => {
            let oid = match admin::resolve_org_id(&state.pool, o).await {
                Ok(oid) => oid,
                Err(e) => return json_error(StatusCode::NOT_FOUND, e.to_string()),
            };
            if let Err(r) = require_org_access(&state, &id, &oid, true, false).await {
                return r;
            }
            Some(oid)
        }
        None => {
            if let Err(r) = require_global_admin(&id) {
                return r;
            }
            None
        }
    };
    if let Err(e) = admin::ensure_system_user(&state.pool).await {
        return db_err("ensure_system_user", e);
    }
    let rid = Uuid::now_v7().to_string();
    let row: RelayRow = match sqlx::query_as(
        "INSERT INTO relays (id, organization_id, name, url, region) \
         VALUES ($1, $2, $3, $4, $5) \
         RETURNING id, organization_id, name, url, region, status, qad_enabled, access_mode, \
                   last_heartbeat_at, created_at",
    )
    .bind(&rid)
    .bind(org_id.as_deref())
    .bind(&req.name)
    .bind(&req.url)
    .bind(&req.region)
    .fetch_one(&state.pool)
    .await
    {
        Ok(r) => r,
        Err(e) => return db_err("create_relay", e),
    };
    let relay = match row.into_summary() {
        Ok(r) => r,
        Err(e) => return db_err("create_relay_summary", e),
    };
    let tok = match admin::issue_relay_token(
        &state.pool,
        org_id.as_deref(),
        relay.id,
        req.token_ttl_minutes,
    )
    .await
    {
        Ok(t) => t,
        Err(e) => return db_err("issue_relay_token", e),
    };
    (
        StatusCode::CREATED,
        Json(json!({
            "relay": relay,
            "registration_token": tok.token,
            "token_hash": tok.token_hash,
            "expires_at": tok.expires_at,
        })),
    )
        .into_response()
}

async fn issue_relay_token(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Path(relay_id): Path<Uuid>,
    body: Option<Json<TtlMinsReq>>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let existing: Option<(Option<String>,)> =
        match sqlx::query_as("SELECT organization_id FROM relays WHERE id = $1")
            .bind(relay_id.to_string())
            .fetch_optional(&state.pool)
            .await
        {
            Ok(r) => r,
            Err(e) => return db_err("issue_relay_token_lookup", e),
        };
    let Some((org_id,)) = existing else {
        return json_error(StatusCode::NOT_FOUND, "relay not found");
    };
    match org_id.as_deref() {
        Some(oid) => {
            if let Err(r) = require_org_access(&state, &id, oid, true, false).await {
                return r;
            }
        }
        None => {
            if let Err(r) = require_global_admin(&id) {
                return r;
            }
        }
    }
    if let Err(e) = admin::ensure_system_user(&state.pool).await {
        return db_err("ensure_system_user", e);
    }
    let ttl = body.map(|Json(v)| v.ttl_minutes).unwrap_or(60);
    match admin::issue_relay_token(&state.pool, org_id.as_deref(), relay_id, ttl).await {
        Ok(tok) => (StatusCode::OK, Json(tok)).into_response(),
        Err(e) => db_err("issue_relay_token", e),
    }
}

async fn delete_relay(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Path(relay_id): Path<Uuid>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let existing: Option<(Option<String>,)> =
        match sqlx::query_as("SELECT organization_id FROM relays WHERE id = $1")
            .bind(relay_id.to_string())
            .fetch_optional(&state.pool)
            .await
        {
            Ok(r) => r,
            Err(e) => return db_err("delete_relay_lookup", e),
        };
    let Some((org_id,)) = existing else {
        return json_error(StatusCode::NOT_FOUND, "relay not found");
    };
    match org_id.as_deref() {
        Some(oid) => {
            if let Err(r) = require_org_access(&state, &id, oid, true, false).await {
                return r;
            }
        }
        None => {
            if let Err(r) = require_global_admin(&id) {
                return r;
            }
        }
    }
    if let Err(e) = sqlx::query("DELETE FROM relays WHERE id = $1")
        .bind(relay_id.to_string())
        .execute(&state.pool)
        .await
    {
        return db_err("delete_relay", e);
    }
    (StatusCode::OK, Json(json!({ "deleted": relay_id }))).into_response()
}

// ---------- Tunnels & Rules ----------

#[derive(Deserialize)]
struct ListTunnelsQuery {
    #[serde(default)]
    org: Option<String>,
    #[serde(default)]
    active_only: bool,
}

async fn list_tunnels(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Query(q): Query<ListTunnelsQuery>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let org_id = match resolve_optional_org_for_read(&state, &id, q.org.as_deref()).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    let rows = match admin::list_tunnels(&state.pool, org_id.as_deref(), q.active_only).await {
        Ok(r) => r,
        Err(e) => return db_err("list_tunnels", e),
    };
    let filtered = filter_by_org_or_network_access(&state, &id, rows, |t| {
        (Some(t.organization_id.clone()), Some(t.network_id))
    })
    .await;
    (StatusCode::OK, Json(json!({ "tunnels": filtered }))).into_response()
}

#[derive(Deserialize)]
struct CreateTunnelReq {
    endpoint: String,
    local_port: i32,
    #[serde(default = "default_https")]
    protocol: String,
    subdomain: String,
    #[serde(default)]
    edge: Option<Uuid>,
    #[serde(default)]
    basic_auth_user: Option<String>,
    #[serde(default = "default_domain")]
    domain: String,
}

fn default_https() -> String {
    "https".into()
}
fn default_domain() -> String {
    "warp.local".into()
}

async fn create_tunnel(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Json(req): Json<CreateTunnelReq>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    if let Err(r) = require_endpoint_access(&state, &id, &req.endpoint, true).await {
        return r;
    }
    let (org_id, net_id) = match extended::resolve_device_context(&state.pool, &req.endpoint).await
    {
        Ok(v) => v,
        Err(e) => return json_error(StatusCode::NOT_FOUND, e.to_string()),
    };
    let edge_domain = if let Some(edge_id) = req.edge {
        match verify_edge_in_org(&state.pool, &org_id, edge_id).await {
            Ok(d) => d,
            Err(r) => return r,
        }
    } else {
        req.domain
    };
    let public_hostname = format!("{}.{edge_domain}", req.subdomain);
    let tid = Uuid::now_v7().to_string();
    let row: Result<TunnelRow, _> = sqlx::query_as(
        "INSERT INTO tunnels (id, organization_id, network_id, endpoint_id, edge_id, local_port, protocol, subdomain, public_hostname, status, basic_auth_user) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'active', $10) \
         RETURNING id, organization_id, network_id, endpoint_id, edge_id, local_port, protocol, \
                   subdomain, public_hostname, status, basic_auth_user, error_message, expires_at, created_at",
    )
    .bind(&tid)
    .bind(&org_id)
    .bind(net_id.to_string())
    .bind(&req.endpoint)
    .bind(req.edge.map(|e| e.to_string()))
    .bind(req.local_port)
    .bind(&req.protocol)
    .bind(&req.subdomain)
    .bind(&public_hostname)
    .bind(req.basic_auth_user.as_deref())
    .fetch_one(&state.pool)
    .await;
    match row.and_then(|r| r.into_summary().map_err(|_| sqlx::Error::RowNotFound)) {
        Ok(t) => (StatusCode::CREATED, Json(t)).into_response(),
        Err(e) => db_err("create_tunnel", e),
    }
}

async fn delete_tunnel(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Path(tid): Path<Uuid>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let existing: Option<(String, String)> =
        match sqlx::query_as("SELECT organization_id, network_id FROM tunnels WHERE id = $1")
            .bind(tid.to_string())
            .fetch_optional(&state.pool)
            .await
        {
            Ok(r) => r,
            Err(e) => return db_err("delete_tunnel_lookup", e),
        };
    let Some((org_id, net_id)) = existing else {
        return json_error(StatusCode::NOT_FOUND, "tunnel not found");
    };
    if let Err(r) = require_network_access(&state, &id, &org_id, &net_id, true, false).await {
        return r;
    }
    if let Err(e) = sqlx::query("DELETE FROM tunnels WHERE id = $1")
        .bind(tid.to_string())
        .execute(&state.pool)
        .await
    {
        return db_err("delete_tunnel", e);
    }
    (StatusCode::OK, Json(json!({ "deleted": tid }))).into_response()
}

#[derive(Deserialize)]
struct OpenTunnelReq {
    endpoint_id: String,
    tunnel_id: String,
    edge_addr: String,
    subdomain: String,
    public_hostname: String,
    local_port: u16,
    protocol: String,
    auth_token: String,
    #[serde(default)]
    redirect_rules: Vec<crate::server::common::RedirectRule>,
    #[serde(default)]
    target_addr: Option<String>,
}

async fn open_tunnel(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Json(req): Json<OpenTunnelReq>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    if let Err(r) = require_endpoint_access(&state, &id, &req.endpoint_id, true).await {
        return r;
    }
    let delivered = state
        .ws_hub
        .push_to(
            &req.endpoint_id,
            crate::server::common::ws::ServerMsg::OpenTunnel {
                tunnel_id: req.tunnel_id,
                edge_addr: req.edge_addr,
                subdomain: req.subdomain,
                public_hostname: req.public_hostname,
                local_port: req.local_port,
                protocol: req.protocol,
                auth_token: req.auth_token,
                redirect_rules: req.redirect_rules,
                target_addr: req.target_addr,
            },
        )
        .await;
    (
        StatusCode::OK,
        Json(json!({ "ok": true, "delivered": delivered })),
    )
        .into_response()
}

#[derive(Deserialize)]
struct StopTunnelReq {
    endpoint_id: String,
    tunnel_id: String,
}

async fn stop_tunnel(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Json(req): Json<StopTunnelReq>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    if let Err(r) = require_endpoint_access(&state, &id, &req.endpoint_id, true).await {
        return r;
    }
    let delivered = state
        .ws_hub
        .push_to(
            &req.endpoint_id,
            crate::server::common::ws::ServerMsg::StopTunnel {
                tunnel_id: req.tunnel_id,
            },
        )
        .await;
    (
        StatusCode::OK,
        Json(json!({ "ok": true, "delivered": delivered })),
    )
        .into_response()
}

#[derive(Deserialize)]
struct TunnelRuleQuery {
    #[serde(default)]
    tunnel: Option<Uuid>,
}

async fn list_tunnel_rules(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Query(q): Query<TunnelRuleQuery>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    if let Some(tid) = q.tunnel {
        let existing: Option<(String, String)> =
            match sqlx::query_as("SELECT organization_id, network_id FROM tunnels WHERE id = $1")
                .bind(tid.to_string())
                .fetch_optional(&state.pool)
                .await
            {
                Ok(r) => r,
                Err(e) => return db_err("list_tunnel_rules_lookup", e),
            };
        let Some((org_id, net_id)) = existing else {
            return json_error(StatusCode::NOT_FOUND, "tunnel not found");
        };
        if let Err(r) = require_network_access(&state, &id, &org_id, &net_id, false, false).await {
            return r;
        }
    } else if !id.has_any_read_access() {
        return json_error(StatusCode::FORBIDDEN, "insufficient WarpAccess permissions");
    }
    let rows = match extended::list_tunnel_rules(&state.pool).await {
        Ok(r) => r,
        Err(e) => return db_err("list_tunnel_rules", e),
    };
    let rows: Vec<_> = match q.tunnel {
        Some(tid) => rows.into_iter().filter(|r| r.tunnel_id == tid).collect(),
        None if id.admin => rows,
        None => {
            let owners: Vec<(String, String, String)> =
                match sqlx::query_as("SELECT id, organization_id, network_id FROM tunnels")
                    .fetch_all(&state.pool)
                    .await
                {
                    Ok(r) => r,
                    Err(e) => return db_err("list_tunnel_rules_owners", e),
                };
            let mut owner_map: HashMap<Uuid, (String, Uuid)> = HashMap::new();
            for (tid_raw, oid, nid_raw) in owners {
                if let (Ok(tid), Ok(nid)) = (Uuid::parse_str(&tid_raw), Uuid::parse_str(&nid_raw)) {
                    owner_map.insert(tid, (oid, nid));
                }
            }
            filter_by_org_or_network_access(&state, &id, rows, |r| {
                owner_map
                    .get(&r.tunnel_id)
                    .map(|(o, n)| (Some(o.clone()), Some(*n)))
                    .unwrap_or((None, None))
            })
            .await
        }
    };
    (StatusCode::OK, Json(json!({ "rules": rows }))).into_response()
}

#[derive(Deserialize)]
struct AddTunnelRuleReq {
    kind: String,
    match_pattern: String,
    target_port: i32,
    #[serde(default)]
    strip_prefix: bool,
}

async fn add_tunnel_rule(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Path(tunnel_id): Path<Uuid>,
    Json(req): Json<AddTunnelRuleReq>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let existing: Option<(String, String)> =
        match sqlx::query_as("SELECT organization_id, network_id FROM tunnels WHERE id = $1")
            .bind(tunnel_id.to_string())
            .fetch_optional(&state.pool)
            .await
        {
            Ok(r) => r,
            Err(e) => return db_err("add_tunnel_rule_lookup", e),
        };
    let Some((org_id, net_id)) = existing else {
        return json_error(StatusCode::NOT_FOUND, "tunnel not found");
    };
    if let Err(r) = require_network_access(&state, &id, &org_id, &net_id, true, false).await {
        return r;
    }
    let (path_pattern, external_port) = if req.kind == "port" {
        let Ok(port) = req.match_pattern.trim().parse::<i32>() else {
            return json_error(
                StatusCode::BAD_REQUEST,
                "port match_pattern must be an integer",
            );
        };
        (None, Some(port))
    } else {
        (Some(req.match_pattern.clone()), None)
    };
    let rid = Uuid::now_v7();
    let priority: i32 = match sqlx::query_scalar(
        "INSERT INTO tunnel_routing_rules (id, tunnel_id, organization_id, kind, priority, path_pattern, external_port, target_port) \
         VALUES ($1, $2, $3, $4, 100, $5, $6, $7) RETURNING priority",
    )
    .bind(rid.to_string())
    .bind(tunnel_id.to_string())
    .bind(&org_id)
    .bind(&req.kind)
    .bind(path_pattern.as_deref())
    .bind(external_port)
    .bind(req.target_port)
    .fetch_one(&state.pool)
    .await
    {
        Ok(p) => p,
        Err(e) => return db_err("add_tunnel_rule", e),
    };
    (
        StatusCode::CREATED,
        Json(TunnelRuleSummary {
            id: rid,
            tunnel_id,
            kind: req.kind,
            match_pattern: req.match_pattern,
            target_port: req.target_port,
            strip_prefix: req.strip_prefix,
            priority,
            enabled: true,
        }),
    )
        .into_response()
}

async fn delete_tunnel_rule(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Path(rid): Path<Uuid>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let existing: Option<(String, String)> = match sqlx::query_as(
        "SELECT t.organization_id, t.network_id FROM tunnel_routing_rules r \
         JOIN tunnels t ON t.id = r.tunnel_id WHERE r.id = $1",
    )
    .bind(rid.to_string())
    .fetch_optional(&state.pool)
    .await
    {
        Ok(r) => r,
        Err(e) => return db_err("delete_tunnel_rule_lookup", e),
    };
    let Some((org_id, net_id)) = existing else {
        return json_error(StatusCode::NOT_FOUND, "tunnel rule not found");
    };
    if let Err(r) = require_network_access(&state, &id, &org_id, &net_id, true, false).await {
        return r;
    }
    if let Err(e) = sqlx::query("DELETE FROM tunnel_routing_rules WHERE id = $1")
        .bind(rid.to_string())
        .execute(&state.pool)
        .await
    {
        return db_err("delete_tunnel_rule", e);
    }
    (StatusCode::OK, Json(json!({ "deleted": rid }))).into_response()
}

// ---------- Routes (Subnet & Hostname) ----------

#[derive(Deserialize)]
struct NetworkFilterQuery {
    #[serde(default)]
    network: Option<Uuid>,
}

async fn list_subnet_routes(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Query(q): Query<NetworkFilterQuery>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    if let Some(nid) = q.network {
        let org: Option<(String,)> =
            match sqlx::query_as("SELECT organization_id FROM networks WHERE id = $1")
                .bind(nid.to_string())
                .fetch_optional(&state.pool)
                .await
            {
                Ok(r) => r,
                Err(e) => return db_err("list_subnet_routes_net", e),
            };
        let Some((org_id,)) = org else {
            return json_error(StatusCode::NOT_FOUND, "network not found");
        };
        if let Err(r) =
            require_network_access(&state, &id, &org_id, &nid.to_string(), false, false).await
        {
            return r;
        }
    } else if !id.has_any_read_access() {
        return json_error(StatusCode::FORBIDDEN, "insufficient WarpAccess permissions");
    }
    let rows = match extended::list_subnet_routes(&state.pool).await {
        Ok(r) => r,
        Err(e) => return db_err("list_subnet_routes", e),
    };
    let rows: Vec<_> = match q.network {
        Some(nid) => rows.into_iter().filter(|r| r.network_id == nid).collect(),
        None if id.admin => rows,
        None => {
            let owners: Vec<(String, String)> =
                match sqlx::query_as("SELECT id, organization_id FROM networks")
                    .fetch_all(&state.pool)
                    .await
                {
                    Ok(r) => r,
                    Err(e) => return db_err("list_subnet_routes_owners", e),
                };
            let mut owner_map: HashMap<Uuid, String> = HashMap::new();
            for (nid_raw, oid) in owners {
                if let Ok(nid) = Uuid::parse_str(&nid_raw) {
                    owner_map.insert(nid, oid);
                }
            }
            filter_by_org_or_network_access(&state, &id, rows, |r| {
                (owner_map.get(&r.network_id).cloned(), Some(r.network_id))
            })
            .await
        }
    };
    (StatusCode::OK, Json(json!({ "subnet_routes": rows }))).into_response()
}

#[derive(Deserialize)]
struct AddSubnetRouteReq {
    network: Uuid,
    endpoint: String,
    cidr: String,
    #[serde(default)]
    description: String,
}

async fn add_subnet_route(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Json(req): Json<AddSubnetRouteReq>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let org_id: String =
        match sqlx::query_scalar("SELECT organization_id FROM networks WHERE id = $1")
            .bind(req.network.to_string())
            .fetch_optional(&state.pool)
            .await
        {
            Ok(Some(o)) => o,
            Ok(None) => return json_error(StatusCode::NOT_FOUND, "network not found"),
            Err(e) => return db_err("add_subnet_route_net", e),
        };
    if let Err(r) =
        require_network_access(&state, &id, &org_id, &req.network.to_string(), true, false).await
    {
        return r;
    }
    if let Err(r) =
        verify_endpoint_in_network(&state.pool, &org_id, req.network, &req.endpoint).await
    {
        return r;
    }
    let rid = Uuid::now_v7().to_string();
    let row: Result<SubnetRouteRow, _> = sqlx::query_as(
        "INSERT INTO subnet_routes (id, endpoint_id, network_id, cidr, description, enabled) \
         VALUES ($1, $2, $3, $4, $5, 1) \
         RETURNING id, network_id, endpoint_id, cidr, COALESCE(description, '') AS description, enabled",
    )
    .bind(&rid)
    .bind(&req.endpoint)
    .bind(req.network.to_string())
    .bind(&req.cidr)
    .bind(&req.description)
    .fetch_one(&state.pool)
    .await;
    match row.and_then(|r| r.into_summary().map_err(|_| sqlx::Error::RowNotFound)) {
        Ok(s) => (StatusCode::CREATED, Json(s)).into_response(),
        Err(e) => db_err("add_subnet_route", e),
    }
}

async fn delete_subnet_route(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Path(rid): Path<Uuid>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let existing: Option<(String, String)> = match sqlx::query_as(
        "SELECT n.organization_id, sr.network_id FROM subnet_routes sr \
         JOIN networks n ON n.id = sr.network_id WHERE sr.id = $1",
    )
    .bind(rid.to_string())
    .fetch_optional(&state.pool)
    .await
    {
        Ok(r) => r,
        Err(e) => return db_err("delete_subnet_route_lookup", e),
    };
    let Some((org_id, net_id)) = existing else {
        return json_error(StatusCode::NOT_FOUND, "subnet route not found");
    };
    if let Err(r) = require_network_access(&state, &id, &org_id, &net_id, true, false).await {
        return r;
    }
    if let Err(e) = sqlx::query("DELETE FROM subnet_routes WHERE id = $1")
        .bind(rid.to_string())
        .execute(&state.pool)
        .await
    {
        return db_err("delete_subnet_route", e);
    }
    (StatusCode::OK, Json(json!({ "deleted": rid }))).into_response()
}

async fn list_hostname_routes(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Query(q): Query<NetworkFilterQuery>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    if let Some(nid) = q.network {
        let org: Option<(String,)> =
            match sqlx::query_as("SELECT organization_id FROM networks WHERE id = $1")
                .bind(nid.to_string())
                .fetch_optional(&state.pool)
                .await
            {
                Ok(r) => r,
                Err(e) => return db_err("list_hostname_routes_net", e),
            };
        let Some((org_id,)) = org else {
            return json_error(StatusCode::NOT_FOUND, "network not found");
        };
        if let Err(r) =
            require_network_access(&state, &id, &org_id, &nid.to_string(), false, false).await
        {
            return r;
        }
    } else if !id.has_any_read_access() {
        return json_error(StatusCode::FORBIDDEN, "insufficient WarpAccess permissions");
    }
    let rows = match extended::list_hostname_routes(&state.pool).await {
        Ok(r) => r,
        Err(e) => return db_err("list_hostname_routes", e),
    };
    let rows: Vec<_> = match q.network {
        Some(nid) => rows.into_iter().filter(|r| r.network_id == nid).collect(),
        None if id.admin => rows,
        None => {
            let owners: Vec<(String, String)> =
                match sqlx::query_as("SELECT id, organization_id FROM networks")
                    .fetch_all(&state.pool)
                    .await
                {
                    Ok(r) => r,
                    Err(e) => return db_err("list_hostname_routes_owners", e),
                };
            let mut owner_map: HashMap<Uuid, String> = HashMap::new();
            for (nid_raw, oid) in owners {
                if let Ok(nid) = Uuid::parse_str(&nid_raw) {
                    owner_map.insert(nid, oid);
                }
            }
            filter_by_org_or_network_access(&state, &id, rows, |r| {
                (owner_map.get(&r.network_id).cloned(), Some(r.network_id))
            })
            .await
        }
    };
    (StatusCode::OK, Json(json!({ "hostname_routes": rows }))).into_response()
}

#[derive(Deserialize)]
struct AddHostnameRouteReq {
    network: Uuid,
    endpoint: String,
    hostname: String,
    target_ip: String,
}

async fn add_hostname_route(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Json(req): Json<AddHostnameRouteReq>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let org_id: String =
        match sqlx::query_scalar("SELECT organization_id FROM networks WHERE id = $1")
            .bind(req.network.to_string())
            .fetch_optional(&state.pool)
            .await
        {
            Ok(Some(o)) => o,
            Ok(None) => return json_error(StatusCode::NOT_FOUND, "network not found"),
            Err(e) => return db_err("add_hostname_route_net", e),
        };
    if let Err(r) =
        require_network_access(&state, &id, &org_id, &req.network.to_string(), true, false).await
    {
        return r;
    }
    if let Err(r) =
        verify_endpoint_in_network(&state.pool, &org_id, req.network, &req.endpoint).await
    {
        return r;
    }
    let rid = Uuid::now_v7().to_string();
    let row: Result<HostnameRouteRow, _> = sqlx::query_as(
        "INSERT INTO hostname_routes (id, endpoint_id, network_id, hostname, target_ip, enabled) \
         VALUES ($1, $2, $3, $4, $5, 1) \
         RETURNING id, network_id, endpoint_id, hostname, COALESCE(target_ip, '') AS target_ip, enabled",
    )
    .bind(&rid)
    .bind(&req.endpoint)
    .bind(req.network.to_string())
    .bind(&req.hostname)
    .bind(&req.target_ip)
    .fetch_one(&state.pool)
    .await;
    match row.and_then(|r| r.into_summary().map_err(|_| sqlx::Error::RowNotFound)) {
        Ok(s) => (StatusCode::CREATED, Json(s)).into_response(),
        Err(e) => db_err("add_hostname_route", e),
    }
}

async fn delete_hostname_route(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Path(rid): Path<Uuid>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let existing: Option<(String, String)> = match sqlx::query_as(
        "SELECT n.organization_id, hr.network_id FROM hostname_routes hr \
         JOIN networks n ON n.id = hr.network_id WHERE hr.id = $1",
    )
    .bind(rid.to_string())
    .fetch_optional(&state.pool)
    .await
    {
        Ok(r) => r,
        Err(e) => return db_err("delete_hostname_route_lookup", e),
    };
    let Some((org_id, net_id)) = existing else {
        return json_error(StatusCode::NOT_FOUND, "hostname route not found");
    };
    if let Err(r) = require_network_access(&state, &id, &org_id, &net_id, true, false).await {
        return r;
    }
    if let Err(e) = sqlx::query("DELETE FROM hostname_routes WHERE id = $1")
        .bind(rid.to_string())
        .execute(&state.pool)
        .await
    {
        return db_err("delete_hostname_route", e);
    }
    (StatusCode::OK, Json(json!({ "deleted": rid }))).into_response()
}

// ---------- Serves ----------

async fn list_serves(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Query(q): Query<OrgFilterQuery>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let org_id = match resolve_optional_org_for_read(&state, &id, q.org.as_deref()).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    let rows = match extended::list_serves(&state.pool).await {
        Ok(r) => r,
        Err(e) => return db_err("list_serves", e),
    };
    let rows: Vec<_> = match org_id {
        Some(ref oid) => rows
            .into_iter()
            .filter(|s| &s.organization_id == oid)
            .collect(),
        None => {
            filter_by_org_or_network_access(&state, &id, rows, |s| {
                (Some(s.organization_id.clone()), Some(s.network_id))
            })
            .await
        }
    };
    (StatusCode::OK, Json(json!({ "serves": rows }))).into_response()
}

#[derive(Deserialize)]
struct CreateServeReq {
    endpoint: String,
    local_port: i32,
    #[serde(default = "default_https")]
    protocol: String,
    hostname: String,
    #[serde(default = "default_all_peers")]
    access_mode: String,
    #[serde(default)]
    allowed_tags: Vec<String>,
}

fn default_all_peers() -> String {
    "all_peers".into()
}

async fn create_serve(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Json(req): Json<CreateServeReq>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    if let Err(r) = require_endpoint_access(&state, &id, &req.endpoint, true).await {
        return r;
    }
    let (org_id, net_id) = match extended::resolve_device_context(&state.pool, &req.endpoint).await
    {
        Ok(v) => v,
        Err(e) => return json_error(StatusCode::NOT_FOUND, e.to_string()),
    };
    let sid = Uuid::now_v7();
    let tags_json = serde_json::to_string(&req.allowed_tags).unwrap_or_else(|_| "[]".into());
    let created_at: String = match sqlx::query_scalar(
        "INSERT INTO serves (id, organization_id, network_id, endpoint_id, local_port, protocol, internal_hostname, status, access_mode, allowed_tags) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, 'active', $8, $9) RETURNING created_at",
    )
    .bind(sid.to_string())
    .bind(&org_id)
    .bind(net_id.to_string())
    .bind(&req.endpoint)
    .bind(req.local_port)
    .bind(&req.protocol)
    .bind(&req.hostname)
    .bind(&req.access_mode)
    .bind(&tags_json)
    .fetch_one(&state.pool)
    .await
    {
        Ok(c) => c,
        Err(e) => return db_err("create_serve", e),
    };
    (
        StatusCode::CREATED,
        Json(ServeSummary {
            id: sid,
            organization_id: org_id,
            network_id: net_id,
            endpoint_id: req.endpoint,
            local_port: req.local_port,
            protocol: req.protocol,
            internal_hostname: req.hostname,
            access_mode: req.access_mode,
            allowed_tags: req.allowed_tags,
            status: "active".into(),
            active_sessions: 0,
            created_at,
        }),
    )
        .into_response()
}

async fn delete_serve(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Path(sid): Path<Uuid>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let existing: Option<(String, String)> =
        match sqlx::query_as("SELECT organization_id, network_id FROM serves WHERE id = $1")
            .bind(sid.to_string())
            .fetch_optional(&state.pool)
            .await
        {
            Ok(r) => r,
            Err(e) => return db_err("delete_serve_lookup", e),
        };
    let Some((org_id, net_id)) = existing else {
        return json_error(StatusCode::NOT_FOUND, "serve not found");
    };
    if let Err(r) = require_network_access(&state, &id, &org_id, &net_id, true, false).await {
        return r;
    }
    if let Err(e) = sqlx::query("DELETE FROM serves WHERE id = $1")
        .bind(sid.to_string())
        .execute(&state.pool)
        .await
    {
        return db_err("delete_serve", e);
    }
    (StatusCode::OK, Json(json!({ "deleted": sid }))).into_response()
}

#[derive(Deserialize)]
struct StartServeReq {
    endpoint_id: String,
    serve_id: String,
    port: u16,
    protocol: String,
    internal_hostname: String,
    #[serde(default)]
    certificate_pem: Option<String>,
    #[serde(default)]
    private_key_pem: Option<String>,
    #[serde(default = "default_all_peers")]
    access_mode: String,
    #[serde(default)]
    allowed_tags: Vec<String>,
    #[serde(default)]
    allowed_endpoint_ids: Vec<String>,
    #[serde(default)]
    target_addr: Option<String>,
}

async fn start_serve(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Json(req): Json<StartServeReq>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    if let Err(r) = require_endpoint_access(&state, &id, &req.endpoint_id, true).await {
        return r;
    }
    let delivered = state
        .ws_hub
        .push_to(
            &req.endpoint_id,
            crate::server::common::ws::ServerMsg::StartServe {
                serve_id: req.serve_id,
                port: req.port,
                protocol: req.protocol,
                internal_hostname: req.internal_hostname,
                certificate_pem: req.certificate_pem,
                private_key_pem: req.private_key_pem,
                access_mode: req.access_mode,
                allowed_tags: req.allowed_tags,
                allowed_endpoint_ids: req.allowed_endpoint_ids,
                target_addr: req.target_addr,
            },
        )
        .await;
    (
        StatusCode::OK,
        Json(json!({ "ok": true, "delivered": delivered })),
    )
        .into_response()
}

#[derive(Deserialize)]
struct StopServeReq {
    endpoint_id: String,
    serve_id: String,
}

async fn stop_serve(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Json(req): Json<StopServeReq>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    if let Err(r) = require_endpoint_access(&state, &id, &req.endpoint_id, true).await {
        return r;
    }
    let delivered = state
        .ws_hub
        .push_to(
            &req.endpoint_id,
            crate::server::common::ws::ServerMsg::StopServe {
                serve_id: req.serve_id,
            },
        )
        .await;
    (
        StatusCode::OK,
        Json(json!({ "ok": true, "delivered": delivered })),
    )
        .into_response()
}

// ---------- Policies (CRUD + diff / drift / history) ----------

async fn list_policies(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Query(q): Query<OrgFilterQuery>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let org_id = match resolve_optional_org_for_read(&state, &id, q.org.as_deref()).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    let rows = match extended::list_policies(&state.pool).await {
        Ok(r) => r,
        Err(e) => return db_err("list_policies", e),
    };
    let rows: Vec<_> = match org_id {
        Some(ref oid) => rows
            .into_iter()
            .filter(|p| &p.organization_id == oid)
            .collect(),
        None => {
            filter_by_org_or_network_access(&state, &id, rows, |p| {
                (Some(p.organization_id.clone()), p.network_id)
            })
            .await
        }
    };
    (StatusCode::OK, Json(json!({ "policies": rows }))).into_response()
}

#[derive(Deserialize)]
struct CreatePolicyReq {
    org: String,
    #[serde(default)]
    network: Option<Uuid>,
    name: String,
    action: String,
    src: String,
    dst: String,
    #[serde(default = "default_any")]
    protocol: String,
    #[serde(default = "default_star")]
    ports: String,
    #[serde(default = "default_priority")]
    priority: i32,
}

fn default_any() -> String {
    "any".into()
}
fn default_star() -> String {
    "*".into()
}
fn default_priority() -> i32 {
    100
}

async fn create_policy(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Json(req): Json<CreatePolicyReq>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let org_id = match admin::resolve_org_id(&state.pool, &req.org).await {
        Ok(o) => o,
        Err(e) => return json_error(StatusCode::NOT_FOUND, e.to_string()),
    };
    if let Some(net) = req.network {
        if let Err(r) = verify_org_network(&state.pool, &org_id, net).await {
            return r;
        }
        if let Err(r) =
            require_network_access(&state, &id, &org_id, &net.to_string(), true, false).await
        {
            return r;
        }
    } else if let Err(r) = require_org_access(&state, &id, &org_id, true, false).await {
        return r;
    }
    let scope = if req.network.is_some() {
        "network"
    } else {
        "organization"
    };
    let src_json = serde_json::to_string(&extended::selector_to_json(&req.src, None))
        .unwrap_or_else(|_| "{}".into());
    let dst_json = serde_json::to_string(&extended::selector_to_json(&req.dst, None))
        .unwrap_or_else(|_| "{}".into());
    let ports_json =
        serde_json::to_string(&extended::ports_to_json(&req.ports)).unwrap_or_else(|_| "[]".into());
    let pid = Uuid::now_v7();
    if let Err(e) = sqlx::query(
        "INSERT INTO policies (id, organization_id, network_id, scope, slug, src_selector, dst_selector, action, ports, protocol, priority, enabled) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 1)",
    )
    .bind(pid.to_string())
    .bind(&org_id)
    .bind(req.network.map(|n| n.to_string()))
    .bind(scope)
    .bind(&req.name)
    .bind(&src_json)
    .bind(&dst_json)
    .bind(&req.action)
    .bind(&ports_json)
    .bind(&req.protocol)
    .bind(req.priority)
    .execute(&state.pool)
    .await
    {
        return db_err("create_policy", e);
    }
    (
        StatusCode::CREATED,
        Json(PolicyRuleSummary {
            id: pid,
            organization_id: org_id,
            network_id: req.network,
            name: req.name,
            action: req.action,
            src: req.src,
            dst: req.dst,
            protocol: req.protocol,
            ports: req.ports,
            priority: req.priority,
            enabled: true,
        }),
    )
        .into_response()
}

async fn delete_policy(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Path(pid): Path<Uuid>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let existing: Option<(String, Option<String>)> =
        match sqlx::query_as("SELECT organization_id, network_id FROM policies WHERE id = $1")
            .bind(pid.to_string())
            .fetch_optional(&state.pool)
            .await
        {
            Ok(r) => r,
            Err(e) => return db_err("delete_policy_lookup", e),
        };
    let Some((org_id, net_id)) = existing else {
        return json_error(StatusCode::NOT_FOUND, "policy not found");
    };
    if let Some(ref net) = net_id {
        if let Err(r) = require_network_access(&state, &id, &org_id, net, true, false).await {
            return r;
        }
    } else if let Err(r) = require_org_access(&state, &id, &org_id, true, false).await {
        return r;
    }
    if let Err(e) = sqlx::query("DELETE FROM policies WHERE id = $1")
        .bind(pid.to_string())
        .execute(&state.pool)
        .await
    {
        return db_err("delete_policy", e);
    }
    (StatusCode::OK, Json(json!({ "deleted": pid }))).into_response()
}

#[derive(Deserialize)]
struct PolicyCompareReq {
    #[serde(default)]
    org: Option<String>,
    content: String,
    #[serde(default)]
    filename: Option<String>,
}

async fn build_live_policy_doc(
    pool: &sqlx::SqlitePool,
    org_id: Option<&str>,
) -> anyhow::Result<PolicyDocument> {
    let all = extended::list_policies(pool).await?;
    let mut doc = PolicyDocument::default();
    for p in all {
        if let Some(oid) = org_id
            && p.organization_id != oid
        {
            continue;
        }
        let ports: Vec<String> = if p.ports == "*" || p.ports.is_empty() {
            Vec::new()
        } else {
            p.ports.split(',').map(|s| s.trim().to_string()).collect()
        };
        doc.acls.push(
            crate::server::policy_engine::PolicyDocument::default()
                .acls
                .into_iter()
                .next()
                .unwrap_or_else(|| {
                    serde_json::from_value(json!({
                        "name": p.name,
                        "slug": p.name,
                        "action": p.action,
                        "src": [p.src],
                        "dst": [p.dst],
                        "ports": ports,
                        "protocol": p.protocol,
                        "priority": p.priority,
                        "enabled": p.enabled,
                    }))
                    .expect("acl rule json")
                }),
        );
    }
    Ok(doc)
}

fn detect_policy_format(filename: Option<&str>) -> PolicyFormat {
    match filename.and_then(|f| f.rsplit('.').next()) {
        Some("hcl") => PolicyFormat::Hcl,
        Some("yaml" | "yml") => PolicyFormat::Yaml,
        _ => PolicyFormat::Json,
    }
}

#[allow(clippy::result_large_err)]
async fn compare_policies_inner(
    state: &SharedState,
    id: &UserIdentity,
    req: PolicyCompareReq,
) -> Result<Value, Response> {
    if req.org.is_none() {
        require_global_admin(id)?;
    }
    let org_id = resolve_optional_org_for_read(state, id, req.org.as_deref()).await?;
    let fmt = detect_policy_format(req.filename.as_deref());
    let desired = policy_engine::parse_document(fmt, &req.content)
        .map_err(|e| json_error(StatusCode::BAD_REQUEST, format!("policy parse error: {e}")))?;
    let live = build_live_policy_doc(&state.pool, org_id.as_deref())
        .await
        .map_err(|e| db_err("build_live_policy_doc", e))?;
    let diff = policy_engine::diff(&live, &desired);
    let live_hash = policy_engine::content_hash(&live);
    let desired_hash = policy_engine::content_hash(&desired);
    Ok(json!({
        "org_id": org_id,
        "drifted": !diff.changes.is_empty(),
        "has_changes": !diff.changes.is_empty(),
        "live_hash": live_hash,
        "desired_hash": desired_hash,
        "changes": diff.changes,
    }))
}

async fn diff_policies(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Json(req): Json<PolicyCompareReq>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    match compare_policies_inner(&state, &id, req).await {
        Ok(v) => (StatusCode::OK, Json(v)).into_response(),
        Err(r) => r,
    }
}

async fn drift_policies(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Json(req): Json<PolicyCompareReq>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    match compare_policies_inner(&state, &id, req).await {
        Ok(v) => (StatusCode::OK, Json(v)).into_response(),
        Err(r) => r,
    }
}

#[derive(Serialize, sqlx::FromRow)]
struct PolicyRevisionRow {
    id: String,
    organization_id: String,
    network_id: Option<String>,
    version: i64,
    content_hash: String,
    source: String,
    created_at: String,
}

async fn policy_history(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Query(q): Query<OrgFilterQuery>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let org_id = match resolve_optional_org_for_read(&state, &id, q.org.as_deref()).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    let rows: Result<Vec<PolicyRevisionRow>, _> =
        match org_id {
            Some(oid) => sqlx::query_as(
                "SELECT id, organization_id, network_id, version, content_hash, source, created_at \
                 FROM policy_revisions WHERE organization_id = $1 ORDER BY version DESC LIMIT 100",
            )
            .bind(oid)
            .fetch_all(&state.pool)
            .await,
            None => sqlx::query_as(
                "SELECT id, organization_id, network_id, version, content_hash, source, created_at \
                 FROM policy_revisions ORDER BY created_at DESC LIMIT 100",
            )
            .fetch_all(&state.pool)
            .await,
        };
    let rows = match rows {
        Ok(r) => r,
        Err(e) => return db_err("policy_history", e),
    };
    let filtered =
        filter_by_org_access(&state, &id, rows, |r| Some(r.organization_id.as_str())).await;
    (StatusCode::OK, Json(json!({ "revisions": filtered }))).into_response()
}

// ---------- SSH Policies, Sessions & Recordings ----------

async fn list_ssh_policies(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Query(q): Query<OrgFilterQuery>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let org_id = match resolve_optional_org_for_read(&state, &id, q.org.as_deref()).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    let rows = match extended::list_ssh_policies(&state.pool).await {
        Ok(r) => r,
        Err(e) => return db_err("list_ssh_policies", e),
    };
    let rows: Vec<_> = match org_id {
        Some(ref oid) => rows
            .into_iter()
            .filter(|p| &p.organization_id == oid)
            .collect(),
        None => {
            filter_by_org_or_network_access(&state, &id, rows, |p| {
                (Some(p.organization_id.clone()), p.network_id)
            })
            .await
        }
    };
    (StatusCode::OK, Json(json!({ "ssh_policies": rows }))).into_response()
}

#[derive(Deserialize)]
struct CreateSshPolicyReq {
    org: String,
    #[serde(default)]
    network: Option<Uuid>,
    name: String,
    src: String,
    dst: String,
    #[serde(default)]
    allowed_users: Vec<String>,
    #[serde(default)]
    record: bool,
    #[serde(default = "default_allow")]
    action: String,
}

async fn create_ssh_policy(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Json(req): Json<CreateSshPolicyReq>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let org_id = match admin::resolve_org_id(&state.pool, &req.org).await {
        Ok(o) => o,
        Err(e) => return json_error(StatusCode::NOT_FOUND, e.to_string()),
    };
    let net_id = match req.network {
        Some(net) => {
            if let Err(r) = verify_org_network(&state.pool, &org_id, net).await {
                return r;
            }
            if let Err(r) =
                require_network_access(&state, &id, &org_id, &net.to_string(), true, false).await
            {
                return r;
            }
            net
        }
        None => {
            if let Err(r) = require_org_access(&state, &id, &org_id, true, false).await {
                return r;
            }
            match extended::resolve_org_network(&state.pool, &org_id, None).await {
                Ok(n) => n,
                Err(e) => {
                    let msg = e.to_string();
                    let code = if msg.contains("not found") {
                        StatusCode::NOT_FOUND
                    } else {
                        StatusCode::BAD_REQUEST
                    };
                    return json_error(code, msg);
                }
            }
        }
    };
    let db_action = if req.action == "deny" {
        "deny"
    } else {
        "accept"
    };
    let src_json = serde_json::to_string(&extended::selector_to_json(&req.src, Some(&req.name)))
        .unwrap_or_else(|_| "{}".into());
    let dst_json = serde_json::to_string(&extended::selector_to_json(&req.dst, None))
        .unwrap_or_else(|_| "{}".into());
    let users_json = serde_json::to_string(&req.allowed_users).unwrap_or_else(|_| "[]".into());
    let pid = Uuid::now_v7();
    let priority: i32 = match sqlx::query_scalar(
        "INSERT INTO ssh_policies (id, network_id, src_selector, dst_selector, action, users, record, priority) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, 100) RETURNING priority",
    )
    .bind(pid.to_string())
    .bind(net_id.to_string())
    .bind(&src_json)
    .bind(&dst_json)
    .bind(db_action)
    .bind(&users_json)
    .bind(req.record)
    .fetch_one(&state.pool)
    .await
    {
        Ok(p) => p,
        Err(e) => return db_err("create_ssh_policy", e),
    };
    (
        StatusCode::CREATED,
        Json(SshPolicySummary {
            id: pid,
            organization_id: org_id,
            network_id: Some(net_id),
            name: req.name,
            src: req.src,
            dst: req.dst,
            allowed_users: req.allowed_users,
            record_session: req.record,
            action: if db_action == "deny" { "deny" } else { "allow" }.into(),
            priority,
        }),
    )
        .into_response()
}

async fn delete_ssh_policy(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Path(pid): Path<Uuid>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let existing: Option<(String, String)> = match sqlx::query_as(
        "SELECT n.organization_id, sp.network_id FROM ssh_policies sp \
         JOIN networks n ON n.id = sp.network_id WHERE sp.id = $1",
    )
    .bind(pid.to_string())
    .fetch_optional(&state.pool)
    .await
    {
        Ok(r) => r,
        Err(e) => return db_err("delete_ssh_policy_lookup", e),
    };
    let Some((org_id, net_id)) = existing else {
        return json_error(StatusCode::NOT_FOUND, "ssh policy not found");
    };
    if let Err(r) = require_network_access(&state, &id, &org_id, &net_id, true, false).await {
        return r;
    }
    if let Err(e) = sqlx::query("DELETE FROM ssh_policies WHERE id = $1")
        .bind(pid.to_string())
        .execute(&state.pool)
        .await
    {
        return db_err("delete_ssh_policy", e);
    }
    (StatusCode::OK, Json(json!({ "deleted": pid }))).into_response()
}

async fn list_ssh_sessions(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Query(q): Query<OrgFilterQuery>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let org_id = match resolve_optional_org_for_read(&state, &id, q.org.as_deref()).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    let rows = match extended::list_ssh_sessions(&state.pool).await {
        Ok(r) => r,
        Err(e) => return db_err("list_ssh_sessions", e),
    };
    let rows: Vec<_> = match org_id {
        Some(ref oid) => rows
            .into_iter()
            .filter(|s| &s.organization_id == oid)
            .collect(),
        None => filter_by_org_access(&state, &id, rows, |s| Some(s.organization_id.as_str())).await,
    };
    (StatusCode::OK, Json(json!({ "ssh_sessions": rows }))).into_response()
}

#[derive(Deserialize, Default)]
struct KillSshReq {
    #[serde(default)]
    endpoint_id: Option<String>,
}

async fn kill_ssh_session(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Path(sid): Path<Uuid>,
    body: Option<Json<KillSshReq>>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let body_ep = body.and_then(|Json(b)| b.endpoint_id);
    if let Some(ref req_ep) = body_ep
        && let Err(r) = require_endpoint_access(&state, &id, req_ep, true).await
    {
        return r;
    }
    let existing: Option<(String, String)> = match sqlx::query_as(
        "SELECT organization_id, dst_endpoint_id FROM ssh_sessions WHERE id = $1",
    )
    .bind(sid.to_string())
    .fetch_optional(&state.pool)
    .await
    {
        Ok(r) => r,
        Err(e) => return db_err("kill_ssh_session_lookup", e),
    };
    let target_ep = match existing {
        Some((org_id, dst_ep)) => {
            if let Err(r) = require_endpoint_access(&state, &id, &dst_ep, true).await {
                if r.status() == StatusCode::NOT_FOUND {
                    if let Err(org_err) =
                        require_org_access(&state, &id, &org_id, true, false).await
                    {
                        return org_err;
                    }
                } else {
                    return r;
                }
            }
            Some(dst_ep)
        }
        None => {
            if body_ep.is_none() {
                return json_error(StatusCode::NOT_FOUND, "ssh session not found");
            }
            body_ep
        }
    };
    let now = now_rfc3339();
    let _ = sqlx::query("UPDATE ssh_sessions SET status = 'killed', ended_at = $2 WHERE id = $1")
        .bind(sid.to_string())
        .bind(&now)
        .execute(&state.pool)
        .await;
    let mut delivered = false;
    if let Some(ep) = target_ep {
        delivered = state
            .ws_hub
            .push_to(
                &ep,
                crate::server::common::ws::ServerMsg::KillSshSession {
                    session_id: sid.to_string(),
                },
            )
            .await;
    }
    (
        StatusCode::OK,
        Json(json!({ "terminated": sid, "delivered": delivered })),
    )
        .into_response()
}

#[derive(Serialize, sqlx::FromRow)]
struct SshRecordingSummary {
    id: String,
    session_id: String,
    organization_id: String,
    network_id: String,
    recorder_endpoint_id: String,
    byte_size: i64,
    duration_ms: Option<i64>,
    created_at: String,
}

async fn list_ssh_recordings(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Query(q): Query<OrgFilterQuery>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let org_id = match resolve_optional_org_for_read(&state, &id, q.org.as_deref()).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    let rows: Result<Vec<SshRecordingSummary>, _> = match org_id {
        Some(oid) => {
            sqlx::query_as(
                "SELECT id, session_id, organization_id, network_id, recorder_endpoint_id, byte_size, duration_ms, created_at \
                 FROM ssh_recordings WHERE organization_id = $1 ORDER BY created_at DESC LIMIT 200",
            )
            .bind(oid)
            .fetch_all(&state.pool)
            .await
        }
        None => {
            sqlx::query_as(
                "SELECT id, session_id, organization_id, network_id, recorder_endpoint_id, byte_size, duration_ms, created_at \
                 FROM ssh_recordings ORDER BY created_at DESC LIMIT 200",
            )
            .fetch_all(&state.pool)
            .await
        }
    };
    let rows = match rows {
        Ok(r) => r,
        Err(e) => return db_err("list_ssh_recordings", e),
    };
    let filtered =
        filter_by_org_access(&state, &id, rows, |r| Some(r.organization_id.as_str())).await;
    (StatusCode::OK, Json(json!({ "ssh_recordings": filtered }))).into_response()
}

// ---------- Transfers ----------

async fn list_transfers(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Query(q): Query<OrgFilterQuery>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let org_id = match resolve_optional_org_for_read(&state, &id, q.org.as_deref()).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    let rows = match extended::list_transfers(&state.pool).await {
        Ok(r) => r,
        Err(e) => return db_err("list_transfers", e),
    };
    let rows: Vec<_> = match org_id {
        Some(ref oid) => rows
            .into_iter()
            .filter(|t| &t.organization_id == oid)
            .collect(),
        None => filter_by_org_access(&state, &id, rows, |t| Some(t.organization_id.as_str())).await,
    };
    (StatusCode::OK, Json(json!({ "transfers": rows }))).into_response()
}

#[derive(Deserialize)]
struct DecideTransferReq {
    decision: String,
}

async fn decide_transfer(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Path(tid): Path<Uuid>,
    Json(req): Json<DecideTransferReq>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let status = match req.decision.as_str() {
        "accept" => "transferring",
        "reject" => "rejected",
        _ => return json_error(StatusCode::BAD_REQUEST, "decision must be accept or reject"),
    };
    let existing: Option<(String,)> =
        match sqlx::query_as("SELECT organization_id FROM file_transfers WHERE id = $1")
            .bind(tid.to_string())
            .fetch_optional(&state.pool)
            .await
        {
            Ok(r) => r,
            Err(e) => return db_err("decide_transfer_lookup", e),
        };
    let Some((org_id,)) = existing else {
        return json_error(StatusCode::NOT_FOUND, "transfer not found");
    };
    if let Err(r) = require_org_access(&state, &id, &org_id, true, false).await {
        return r;
    }
    if let Err(e) = sqlx::query("UPDATE file_transfers SET status = $2 WHERE id = $1")
        .bind(tid.to_string())
        .bind(status)
        .execute(&state.pool)
        .await
    {
        return db_err("decide_transfer", e);
    }
    (StatusCode::OK, Json(json!({ "id": tid, "status": status }))).into_response()
}

#[derive(Deserialize)]
struct SendFilePushReq {
    endpoint_id: String,
    transfer_id: String,
    path: String,
    target: String,
    #[serde(default)]
    message: Option<String>,
}

async fn send_file_push(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Json(req): Json<SendFilePushReq>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    if let Err(r) = require_endpoint_access(&state, &id, &req.endpoint_id, true).await {
        return r;
    }
    let delivered = state
        .ws_hub
        .push_to(
            &req.endpoint_id,
            crate::server::common::ws::ServerMsg::SendFile {
                transfer_id: req.transfer_id,
                path: req.path,
                target: req.target,
                message: req.message,
            },
        )
        .await;
    (
        StatusCode::OK,
        Json(json!({ "ok": true, "delivered": delivered })),
    )
        .into_response()
}

#[derive(Deserialize)]
struct TransferPushReq {
    endpoint_id: String,
    transfer_id: String,
    #[serde(default)]
    reason: Option<String>,
}

async fn accept_transfer_push(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Json(req): Json<TransferPushReq>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    if let Err(r) = require_endpoint_access(&state, &id, &req.endpoint_id, true).await {
        return r;
    }
    let delivered = state
        .ws_hub
        .push_to(
            &req.endpoint_id,
            crate::server::common::ws::ServerMsg::AcceptTransfer {
                transfer_id: req.transfer_id,
            },
        )
        .await;
    (
        StatusCode::OK,
        Json(json!({ "ok": true, "delivered": delivered })),
    )
        .into_response()
}

async fn reject_transfer_push(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Json(req): Json<TransferPushReq>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    if let Err(r) = require_endpoint_access(&state, &id, &req.endpoint_id, true).await {
        return r;
    }
    let delivered = state
        .ws_hub
        .push_to(
            &req.endpoint_id,
            crate::server::common::ws::ServerMsg::RejectTransfer {
                transfer_id: req.transfer_id,
                reason: req.reason,
            },
        )
        .await;
    (
        StatusCode::OK,
        Json(json!({ "ok": true, "delivered": delivered })),
    )
        .into_response()
}

// ---------- Audit ----------

async fn list_audit_logs(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    if let Err(r) = require_global_admin(&id) {
        return r;
    }
    match extended::list_audit_logs(&state.pool).await {
        Ok(logs) => (StatusCode::OK, Json(json!({ "audit_logs": logs }))).into_response(),
        Err(e) => db_err("list_audit_logs", e),
    }
}

async fn audit_ingest(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Json(req): Json<crate::server::audit::AuditIngestRequest>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    if let Err(r) = require_global_admin(&id) {
        return r;
    }
    if req.events.is_empty() {
        return json_error(StatusCode::BAD_REQUEST, "events array required");
    }
    let count = req.events.len();
    for event in req.events {
        state.audit.emit(event.into());
    }
    (StatusCode::ACCEPTED, Json(json!({ "accepted": count }))).into_response()
}

#[derive(Deserialize)]
struct AuditVerifyReq {
    org: String,
}

async fn audit_verify(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Json(req): Json<AuditVerifyReq>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let org_id = match admin::resolve_org_id(&state.pool, &req.org).await {
        Ok(o) => o,
        Err(_) => req.org.clone(),
    };
    if let Err(r) = require_org_access(&state, &id, &org_id, false, true).await {
        return r;
    }
    let hmac_key = if let Some(ref k) = state.audit_hmac_key
        && k.len() >= 32
    {
        k.clone()
    } else {
        match std::env::var("WARP_AUDIT_HMAC_KEY") {
            Ok(k) if k.len() >= 32 => k.into_bytes(),
            _ => {
                return json_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "WARP_AUDIT_HMAC_KEY is not configured on control server",
                );
            }
        }
    };
    match crate::server::audit::verify_org_chain(&state.pool, &hmac_key, &org_id).await {
        Ok(report) => (
            StatusCode::OK,
            Json(json!({
                "org": org_id,
                "ok": report.error.is_none(),
                "events_verified": report.events_verified,
                "first_sequence": report.first_sequence,
                "last_sequence": report.last_sequence,
                "broken_at": report.broken_at,
                "error": report.error,
                "verified_at": Timestamp::now().to_string(),
            })),
        )
            .into_response(),
        Err(e) => db_err("audit_verify", e),
    }
}

// ---------- Internal CAs ----------

async fn list_cas(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Query(q): Query<OrgFilterQuery>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let org_id = match resolve_optional_org_for_read(&state, &id, q.org.as_deref()).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    let rows = match extended::list_internal_cas(&state.pool).await {
        Ok(r) => r,
        Err(e) => return db_err("list_cas", e),
    };
    let rows: Vec<_> = match org_id {
        Some(ref oid) => rows
            .into_iter()
            .filter(|c| &c.organization_id == oid)
            .collect(),
        None => filter_by_org_access(&state, &id, rows, |c| Some(c.organization_id.as_str())).await,
    };
    (StatusCode::OK, Json(json!({ "internal_cas": rows }))).into_response()
}

#[derive(Deserialize)]
struct RotateCaReq {
    org: String,
}

async fn rotate_ca(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Json(req): Json<RotateCaReq>,
) -> Response {
    let id = match auth_user(&state, &headers, peer_ip, transport).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let org_id = match admin::resolve_org_id(&state.pool, &req.org).await {
        Ok(o) => o,
        Err(e) => return json_error(StatusCode::NOT_FOUND, e.to_string()),
    };
    if let Err(r) = require_org_access(&state, &id, &org_id, true, true).await {
        return r;
    }
    match extended::rotate_internal_ca_for_org(&state.pool, &org_id).await {
        Ok(ca) => (StatusCode::OK, Json(ca)).into_response(),
        Err(e) => db_err("rotate_ca", e),
    }
}
