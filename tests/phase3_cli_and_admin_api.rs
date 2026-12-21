use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::process::Command;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use clap::Parser;
use ed25519_dalek::SigningKey;
use hmac::{Hmac, KeyInit, Mac};
use jiff::Timestamp;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;
use tokio::net::TcpListener;
use tower::ServiceExt;

use warp::client::cli::server_config::run_ssh_login;
use warp::server::admin::run_migrations;
use warp::server::audit::{AuditConfig, start_worker};
use warp::server::control::admin::{AdminState, admin_router};
use warp::server::control::config::{Args as ServeArgs, AuthFileConfig, ServerFileConfig};
use warp::server::control::http::public_router;
use warp::server::control::jwt::{
    Audience, Claims, ReadWriteAdmin, ServworksClaims, TokenAlg, TokenVerifier, WarpAccess,
    generate_hs512_key_b64, generate_mldsa65_keypair_b64, parse_hmac_key_bytes,
    parse_mldsa65_secret_bytes, unix_now,
};
use warp::server::control::service_auth::{HDR_NONCE, HDR_SIGNATURE, HDR_TIMESTAMP, ServiceAuth};
use warp::server::control::state::AppState;
use warp::server::control::user_auth::{SshKeyCreatedResponse, UserAuthState};

const TEST_SERVICE_SECRET: &str =
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

async fn test_pool() -> SqlitePool {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .expect("connect sqlite memory");
    run_migrations(&pool).await.expect("apply migrations");
    pool
}

fn test_serve_args() -> ServeArgs {
    #[derive(Parser)]
    struct Wrapper {
        #[command(flatten)]
        serve: ServeArgs,
    }
    let mut args = Wrapper::parse_from(["warp"]).serve;
    args.database_url = Some("sqlite::memory:".to_string());
    args
}

async fn make_app_state(auth_cfg: AuthFileConfig) -> Arc<AppState> {
    let pool = test_pool().await;
    let user_auth = Arc::new(UserAuthState::from_config(&auth_cfg).expect("build user auth"));
    let policy_key = SigningKey::from_bytes(&[9u8; 32]);
    let service_auth = ServiceAuth::new(TEST_SERVICE_SECRET).expect("svc auth");
    let hmac_key = b"0123456789abcdef0123456789abcdef".to_vec();
    let audit = start_worker(
        AuditConfig {
            hmac_key: hmac_key.clone(),
            buffer_capacity: 32,
            batch_size: 32,
            flush_interval: std::time::Duration::from_secs(1),
            webhook_url: None,
            webhook_headers: Vec::new(),
        },
        Vec::new(),
        Vec::new(),
    );
    Arc::new(
        AppState::new(
            test_serve_args(),
            pool,
            policy_key,
            service_auth,
            user_auth,
            audit,
        )
        .with_audit_hmac_key(hmac_key),
    )
}

fn write_temp_file(dir: &tempfile::TempDir, name: &str, contents: &str) -> std::path::PathBuf {
    let path = dir.path().join(name);
    std::fs::write(&path, contents).expect("write temp file");
    path
}

async fn read_json(resp: axum::response::Response) -> Value {
    let bytes = axum::body::to_bytes(resp.into_body(), 2 * 1024 * 1024)
        .await
        .expect("read body");
    serde_json::from_slice(&bytes).expect("parse json")
}

fn sign_service_headers(method: &str, path: &str, body: &[u8]) -> (String, String, String) {
    let ts = Timestamp::now().as_second().to_string();
    let nonce = uuid::Uuid::now_v7().to_string();
    let body_hash = hex::encode(Sha256::digest(body));
    let canonical = format!("{method}\n{path}\n{ts}\n{nonce}\n{body_hash}");
    let mut mac = Hmac::<Sha256>::new_from_slice(TEST_SERVICE_SECRET.as_bytes()).unwrap();
    mac.update(canonical.as_bytes());
    let sig = hex::encode(mac.finalize().into_bytes());
    (ts, nonce, sig)
}

fn build_auth_fixture(dir: &tempfile::TempDir) -> (AuthFileConfig, TokenVerifier) {
    let hs512_b64 = generate_hs512_key_b64();
    let (ml_seed_b64, ml_pub_b64) = generate_mldsa65_keypair_b64();
    let hs512_path = write_temp_file(dir, "hs512.key", &hs512_b64);
    let ml_seed_path = write_temp_file(dir, "mldsa65.key", &ml_seed_b64);
    let ml_pub_path = write_temp_file(dir, "mldsa65.pub", &ml_pub_b64);
    let proxy_secret_path = write_temp_file(dir, "proxy.secret", "phase3-proxy-secret");

    let cfg = ServerFileConfig::parse_toml(&format!(
        r#"
[auth.token]
hs512-secret-file = "{}"
mldsa65-secret-file = "{}"
mldsa65-pubkey-file = "{}"
issuer = "https://auth.servworks.dev/"
audience = "warp"
require-registered-jti = false

[auth.proxy]
trusted-proxies = ["127.0.0.1"]
proxy-secret-file = "{}"
header = "X-Forwarded-Preferred-Username"
groups-header = "X-Forwarded-Groups"
admin-group = "servworks_admins"
"#,
        hs512_path.display(),
        ml_seed_path.display(),
        ml_pub_path.display(),
        proxy_secret_path.display()
    ))
    .expect("parse auth cfg");

    let hs512 = parse_hmac_key_bytes(hs512_b64.as_bytes(), 64).unwrap();
    let sk = parse_mldsa65_secret_bytes(ml_seed_b64.as_bytes()).unwrap();
    let signer =
        TokenVerifier::from_materials(Some(hs512), Some(sk), None, None, None, None).unwrap();
    (cfg.auth, signer)
}

fn mint_test_jwt(
    signer: &TokenVerifier,
    sub: &str,
    jti: &str,
    admin: bool,
    warp: Option<WarpAccess>,
) -> String {
    let now = unix_now();
    signer
        .sign_claims(
            &Claims {
                sub: sub.into(),
                iss: Some("https://auth.servworks.dev/".into()),
                aud: Some(Audience::One("warp".into())),
                iat: now,
                nbf: now,
                exp: now + 3600,
                jti: jti.into(),
                servworks: ServworksClaims {
                    admin,
                    warp,
                    ..Default::default()
                },
            },
            TokenAlg::MlDsa65,
        )
        .expect("sign test jwt")
}

#[tokio::test]
async fn schema_and_whoami_return_expected_fields() {
    let dir = tempfile::tempdir().unwrap();
    let (auth_cfg, signer) = build_auth_fixture(&dir);
    let state = make_app_state(auth_cfg).await;
    let app = public_router(state);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/schema")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let schema = read_json(resp).await;
    assert_eq!(schema["openapi"], "3.1.0");
    assert!(schema["paths"]["/api/v1/admin/orgs"].is_object());
    assert!(schema["paths"]["/api/v1/admin/policies/diff"].is_object());
    assert!(schema["paths"]["/api/v1/admin/snapshot"].is_object());
    assert!(schema["paths"]["/api/v1/tokens"].is_object());

    let admin_tok = mint_test_jwt(&signer, "root", "jti-root-1", true, None);
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/auth/whoami")
                .header("Authorization", format!("Bearer {admin_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let who = read_json(resp).await;
    assert_eq!(who["sub"], "root");
    assert_eq!(who["admin"], true);
    assert_eq!(who["jti"], "jti-root-1");
    assert!(who["exp"].as_i64().unwrap_or(0) > 0);
    assert!(who["groups"].is_array());
    assert_eq!(who["service"], "warp");
}

#[tokio::test]
async fn x_warp_signature_takes_precedence_and_never_falls_through() {
    let dir = tempfile::tempdir().unwrap();
    let (auth_cfg, signer) = build_auth_fixture(&dir);
    let state = make_app_state(auth_cfg).await;
    let admin_app = admin_router(AdminState::new(state, "0.9.5-test"));

    // Valid x-warp-signature succeeds without user credentials.
    let (ts, nonce, sig) = sign_service_headers("GET", "/internal/v1/health", b"");
    let resp = admin_app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/internal/v1/health")
                .header(HDR_TIMESTAMP, ts)
                .header(HDR_NONCE, nonce)
                .header(HDR_SIGNATURE, sig)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Invalid x-warp-signature MUST return 401 even when valid proxy headers are present.
    let mut bad_sig_proxy = Request::builder()
        .method("GET")
        .uri("/internal/v1/health")
        .header(HDR_TIMESTAMP, Timestamp::now().as_second().to_string())
        .header(HDR_NONCE, "nonce-bad-proxy")
        .header(HDR_SIGNATURE, "00".repeat(32))
        .header("X-Forwarded-Preferred-Username", "admin")
        .header("X-Forwarded-Groups", "servworks_admins")
        .header("X-Proxy-Secret", "phase3-proxy-secret")
        .body(Body::empty())
        .unwrap();
    bad_sig_proxy
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from((Ipv4Addr::LOCALHOST, 41234))));
    let resp = admin_app.clone().oneshot(bad_sig_proxy).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Invalid x-warp-signature MUST return 401 even when valid admin Bearer JWT is present.
    let admin_tok = mint_test_jwt(&signer, "root", "jti-sig-check", true, None);
    let resp = admin_app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/internal/v1/health")
                .header(HDR_TIMESTAMP, Timestamp::now().as_second().to_string())
                .header(HDR_NONCE, "nonce-bad-jwt")
                .header(HDR_SIGNATURE, "ff".repeat(32))
                .header("Authorization", format!("Bearer {admin_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn admin_api_rbac_and_crud_enforces_warp_access() {
    let dir = tempfile::tempdir().unwrap();
    let (auth_cfg, signer) = build_auth_fixture(&dir);
    let state = make_app_state(auth_cfg).await;
    let app = public_router(state);

    let admin_tok = mint_test_jwt(&signer, "admin", "jti-adm-1", true, None);
    let nobody_tok = mint_test_jwt(&signer, "nobody", "jti-nob-1", false, None);

    let mut acme_read_orgs = BTreeMap::new();
    acme_read_orgs.insert(
        "acme".into(),
        ReadWriteAdmin {
            read: true,
            write: false,
            admin: false,
        },
    );
    let acme_read_tok = mint_test_jwt(
        &signer,
        "reader",
        "jti-read-1",
        false,
        Some(WarpAccess {
            orgs: acme_read_orgs,
            networks: BTreeMap::new(),
        }),
    );

    let mut acme_rw_orgs = BTreeMap::new();
    acme_rw_orgs.insert(
        "acme".into(),
        ReadWriteAdmin {
            read: true,
            write: true,
            admin: false,
        },
    );
    let acme_rw_tok = mint_test_jwt(
        &signer,
        "editor",
        "jti-rw-1",
        false,
        Some(WarpAccess {
            orgs: acme_rw_orgs,
            networks: BTreeMap::new(),
        }),
    );

    // Anonymous -> 401
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/admin/orgs")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Non-admin without WarpAccess -> 403
    for path in [
        "/api/v1/admin/orgs",
        "/api/v1/admin/stats",
        "/api/v1/admin/snapshot",
        "/api/v1/admin/devices",
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(path)
                    .header("Authorization", format!("Bearer {nobody_tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "path={path}");
    }

    // Global admin creates two orgs: acme and beta.
    for (name, slug) in [("Acme Corp", "acme"), ("Beta Labs", "beta")] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/admin/orgs")
                    .header("Authorization", format!("Bearer {admin_tok}"))
                    .header("Content-Type", "application/json")
                    .body(Body::from(
                        json!({ "name": name, "slug": slug }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
    }

    // Scoped RW user cannot create orgs or read global stats/snapshot -> 403
    for (method, path, body) in [
        (
            "POST",
            "/api/v1/admin/orgs",
            json!({ "name": "Rogue", "slug": "rogue" }).to_string(),
        ),
        ("GET", "/api/v1/admin/stats", String::new()),
        ("GET", "/api/v1/admin/snapshot", String::new()),
    ] {
        let mut b = Request::builder()
            .method(method)
            .uri(path)
            .header("Authorization", format!("Bearer {acme_rw_tok}"));
        if !body.is_empty() {
            b = b.header("Content-Type", "application/json");
        }
        let resp = app
            .clone()
            .oneshot(b.body(Body::from(body)).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{method} {path}");
    }

    // Admin creates networks in acme and beta.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/networks")
                .header("Authorization", format!("Bearer {admin_tok}"))
                .header("Content-Type", "application/json")
                .body(Body::from(
                    json!({ "org": "acme", "name": "prod" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let acme_net = read_json(resp).await;
    let acme_net_id = acme_net["id"].as_str().unwrap().to_string();

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/networks")
                .header("Authorization", format!("Bearer {admin_tok}"))
                .header("Content-Type", "application/json")
                .body(Body::from(
                    json!({ "org": "beta", "name": "secret" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);

    // Reader with acme:read sees only acme's network, never beta's.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/admin/networks")
                .header("Authorization", format!("Bearer {acme_read_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let nets = read_json(resp).await;
    let arr = nets["networks"].as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["name"], "prod");

    // Reader with acme:read cannot write domain/policy in acme -> 403.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/domains")
                .header("Authorization", format!("Bearer {acme_read_tok}"))
                .header("Content-Type", "application/json")
                .body(Body::from(
                    json!({ "org": "acme", "domain": "app.acme.example" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Editor with acme:rw CAN add domain + policy in acme, CANNOT add in beta.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/domains")
                .header("Authorization", format!("Bearer {acme_rw_tok}"))
                .header("Content-Type", "application/json")
                .body(Body::from(
                    json!({ "org": "acme", "domain": "app.acme.example" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/domains")
                .header("Authorization", format!("Bearer {acme_rw_tok}"))
                .header("Content-Type", "application/json")
                .body(Body::from(
                    json!({ "org": "beta", "domain": "app.beta.example" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Editor creates policy rule and runs policy diff/drift/history.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/policies")
                .header("Authorization", format!("Bearer {acme_rw_tok}"))
                .header("Content-Type", "application/json")
                .body(Body::from(
                    json!({
                        "org": "acme",
                        "network": acme_net_id,
                        "name": "allow-web",
                        "action": "allow",
                        "src": "*",
                        "dst": "tag:web",
                        "protocol": "tcp",
                        "ports": "443",
                        "priority": 100
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);

    let desired_policy = json!({
        "version": 1,
        "rules": [
            {
                "name": "allow-ssh",
                "action": "allow",
                "src": ["group:ops"],
                "dst": ["tag:web"],
                "protocol": "tcp",
                "ports": "22",
                "priority": 50
            }
        ]
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/policies/diff")
                .header("Authorization", format!("Bearer {acme_read_tok}"))
                .header("Content-Type", "application/json")
                .body(Body::from(
                    json!({
                        "org": "acme",
                        "filename": "policy.json",
                        "content": desired_policy.to_string()
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let diff = read_json(resp).await;
    assert_eq!(diff["drifted"], true);

    // Admin validates stats, snapshot, and token CRUD (/api/v1/tokens).
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/admin/stats")
                .header("Authorization", format!("Bearer {admin_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let stats = read_json(resp).await;
    assert_eq!(stats["organizations"], 2);
    assert_eq!(stats["networks"], 2);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/admin/snapshot")
                .header("Authorization", format!("Bearer {admin_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let snap = read_json(resp).await;
    assert_eq!(snap["organizations"].as_array().unwrap().len(), 2);

    // Token lifecycle: create -> list -> show -> rotate -> revoke.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/tokens")
                .header("Authorization", format!("Bearer {admin_tok}"))
                .header("Content-Type", "application/json")
                .body(Body::from(
                    json!({
                        "sub": "svc-ci",
                        "name": "ci-deploy",
                        "ttl_seconds": 3600
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let created_tok = read_json(resp).await;
    let tok_jti = created_tok["jti"].as_str().unwrap().to_string();
    assert!(created_tok["token"].as_str().unwrap().contains('.'));

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/v1/tokens/{tok_jti}"))
                .header("Authorization", format!("Bearer {admin_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/tokens/{tok_jti}/rotate"))
                .header("Authorization", format!("Bearer {admin_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let rotated = read_json(resp).await;
    let new_jti = rotated["jti"].as_str().unwrap().to_string();
    assert_ne!(new_jti, tok_jti);

    let resp = app
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!("/api/v1/tokens/{new_jti}"))
                .header("Authorization", format!("Bearer {admin_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn ssh_key_parent_jti_revocation_cascade_expiry_and_subset_check() {
    let dir = tempfile::tempdir().unwrap();
    let (auth_cfg, signer) = build_auth_fixture(&dir);
    let state = make_app_state(auth_cfg).await;

    let key_path = dir.path().join("id_ed25519");
    let status = Command::new("ssh-keygen")
        .args(["-t", "ed25519", "-N", "", "-C", "alice@test", "-f"])
        .arg(&key_path)
        .status()
        .expect("run ssh-keygen");
    assert!(status.success());
    let pubkey = std::fs::read_to_string(key_path.with_extension("pub")).unwrap();

    let mut acme_read = BTreeMap::new();
    acme_read.insert(
        "acme".into(),
        ReadWriteAdmin {
            read: true,
            write: false,
            admin: false,
        },
    );
    let parent_jti = "parent-jti-cascade-1";
    let alice_tok = mint_test_jwt(
        &signer,
        "alice",
        parent_jti,
        false,
        Some(WarpAccess {
            orgs: acme_read.clone(),
            networks: BTreeMap::new(),
        }),
    );
    let admin_tok = mint_test_jwt(&signer, "admin", "admin-jti-cascade-1", true, None);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = public_router(state.clone());
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let base_url = reqwest::Url::parse(&format!("http://{addr}")).unwrap();
    let http = reqwest::Client::new();

    // Subset check: Alice requesting beta:rw when she only has acme:read -> 403 FORBIDDEN.
    let resp = http
        .post(format!("{base_url}api/v1/auth/ssh-keys"))
        .header("Authorization", format!("Bearer {alice_tok}"))
        .json(&json!({
            "name": "overprivileged",
            "public_key": pubkey,
            "permissions": {
                "orgs": {
                    "beta": { "read": true, "write": true, "admin": false }
                }
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Valid subset permissions succeed and bind parent_jti.
    let resp = http
        .post(format!("{base_url}api/v1/auth/ssh-keys"))
        .header("Authorization", format!("Bearer {alice_tok}"))
        .json(&json!({
            "name": "scoped-laptop",
            "public_key": pubkey,
            "permissions": {
                "orgs": {
                    "acme": { "read": true, "write": false, "admin": false }
                }
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let created: SshKeyCreatedResponse = resp.json().await.unwrap();

    // Real SSH login works before parent_jti is revoked.
    let minted = run_ssh_login(&base_url, Some(&key_path), Some("alice"))
        .await
        .expect("ssh login works while parent_jti active");
    assert!(!minted.is_empty());

    // Revoking parent_jti cascades to ssh_verify -> subsequent SSH login rejected.
    let revoke = http
        .delete(format!("{base_url}api/v1/tokens/{parent_jti}"))
        .header("Authorization", format!("Bearer {admin_tok}"))
        .send()
        .await
        .unwrap();
    assert_eq!(revoke.status(), StatusCode::OK);

    let after_parent_revoke = run_ssh_login(&base_url, Some(&key_path), Some("alice")).await;
    assert!(
        after_parent_revoke.is_err(),
        "ssh_verify must reject keys whose parent_jti was revoked"
    );

    // Expired SSH key (expires_at in the past) is also rejected even if parent_jti is cleared.
    sqlx::query("UPDATE user_ssh_keys SET parent_jti = NULL, expires_at = 1 WHERE id = $1")
        .bind(&created.id)
        .execute(&state.pool)
        .await
        .unwrap();
    let after_expiry = run_ssh_login(&base_url, Some(&key_path), Some("alice")).await;
    assert!(
        after_expiry.is_err(),
        "ssh_verify must reject keys with past expires_at"
    );

    server_handle.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_zero_secrets_in_xdg_config_and_json_contract() {
    let dir = tempfile::tempdir().unwrap();
    let (auth_cfg, signer) = build_auth_fixture(&dir);
    let state = make_app_state(auth_cfg).await;

    let admin_jti = "cli-admin-jti-1";
    let admin_tok = mint_test_jwt(&signer, "cli-admin", admin_jti, true, None);
    let now = unix_now();
    sqlx::query(
        "INSERT INTO auth_tokens (jti, name, subject, expires_at, revoked, created_at) \
         VALUES ($1, $2, $3, $4, 0, $5)",
    )
    .bind(admin_jti)
    .bind("cli-test")
    .bind("cli-admin")
    .bind((now + 3600) as i64)
    .bind(now as i64)
    .execute(&state.pool)
    .await
    .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let router = public_router(state);
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let xdg_config = dir.path().join("xdg_config");
    let xdg_state = dir.path().join("xdg_state");
    std::fs::create_dir_all(&xdg_config).unwrap();
    std::fs::create_dir_all(&xdg_state).unwrap();

    let run_warp = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_warp"))
            .args(args)
            .env("XDG_CONFIG_HOME", &xdg_config)
            .env("XDG_STATE_HOME", &xdg_state)
            .env_remove("WARP_TOKEN")
            .env_remove("WARP_URL")
            .env_remove("WARP_SERVER")
            .env_remove("WARP_CONFIG")
            .output()
            .expect("spawn warp binary")
    };

    // Login storing token in XDG_STATE_HOME/oath/tokens.toml, NOT XDG_CONFIG_HOME.
    let out = run_warp(&["auth", "login", "prod", &base_url, &admin_tok, "--json"]);
    assert!(
        out.status.success(),
        "auth login failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let login_json: Value = serde_json::from_slice(&out.stdout).expect("login json");
    assert_eq!(login_json["profile"], "prod");

    let config_toml = std::fs::read_to_string(xdg_config.join("warp/config.toml"))
        .expect("read warp config.toml");
    assert!(
        !config_toml.contains(&admin_tok),
        "token leaked into XDG_CONFIG_HOME/warp/config.toml!"
    );
    let tokens_path = xdg_state.join("oath/tokens.toml");
    let tokens_toml =
        std::fs::read_to_string(&tokens_path).expect("read XDG_STATE_HOME/oath/tokens.toml");
    assert!(tokens_toml.contains(&admin_tok));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&tokens_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Verify --json outputs across auth, org, system, admin.
    let out = run_warp(&["auth", "whoami", "--json"]);
    assert!(out.status.success());
    let who: Value = serde_json::from_slice(&out.stdout).expect("whoami json");
    assert_eq!(who["sub"], "cli-admin");
    assert_eq!(who["jti"], admin_jti);
    assert_eq!(who["service"], "warp");

    let out = run_warp(&[
        "org", "create", "--name", "Acme", "--slug", "acme", "--json",
    ]);
    assert!(
        out.status.success(),
        "org create failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let created_org: Value = serde_json::from_slice(&out.stdout).expect("org create json");
    assert_eq!(created_org["slug"], "acme");

    let out = run_warp(&["org", "ls", "--json"]);
    assert!(out.status.success());
    let orgs: Value = serde_json::from_slice(&out.stdout).expect("org ls json");
    assert_eq!(orgs["organizations"].as_array().unwrap().len(), 1);

    let out = run_warp(&["system", "stats", "--json"]);
    assert!(out.status.success());
    let stats: Value = serde_json::from_slice(&out.stdout).expect("stats json");
    assert_eq!(stats["organizations"], 1);

    let out = run_warp(&["system", "snapshot", "--json"]);
    assert!(out.status.success());
    let snap: Value = serde_json::from_slice(&out.stdout).expect("snapshot json");
    assert_eq!(snap["organizations"].as_array().unwrap().len(), 1);

    let out = run_warp(&["system", "schema", "--json"]);
    assert!(out.status.success());
    let schema: Value = serde_json::from_slice(&out.stdout).expect("schema json");
    assert_eq!(schema["openapi"], "3.1.0");

    let out = run_warp(&["admin", "gen-key", "--json"]);
    assert!(out.status.success());
    let gk: Value = serde_json::from_slice(&out.stdout).expect("gen-key json");
    assert!(gk["policy_key_base64"].as_str().is_some());

    // Remote auth logout --revoke revokes admin_jti on server and clears local token.
    let out = run_warp(&["auth", "logout", "--revoke", "--json"]);
    assert!(
        out.status.success(),
        "auth logout --revoke failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let logout_json: Value = serde_json::from_slice(&out.stdout).expect("logout json");
    assert_eq!(logout_json["revoked"], true);

    // Subsequent whoami with the revoked token returns exit code 3 (EXIT_UNAUTHORIZED).
    let out = run_warp(&["auth", "whoami", "--url", &base_url, "--token", &admin_tok]);
    assert_eq!(out.status.code(), Some(3));

    server_handle.abort();
}
