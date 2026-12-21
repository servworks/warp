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

use oath::client::run_ssh_login;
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
use warp::server::control::user_auth::{SSH_LOGIN_NAMESPACE, SshKeyCreatedResponse, UserAuthState};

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
    let minted = run_ssh_login(&base_url, SSH_LOGIN_NAMESPACE, Some(&key_path))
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

    let after_parent_revoke = run_ssh_login(&base_url, SSH_LOGIN_NAMESPACE, Some(&key_path)).await;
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
    let after_expiry = run_ssh_login(&base_url, SSH_LOGIN_NAMESPACE, Some(&key_path)).await;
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

#[tokio::test]
async fn cross_tenant_idor_injection_filtering_and_network_scope() {
    let dir = tempfile::tempdir().unwrap();
    let (auth_cfg, signer) = build_auth_fixture(&dir);
    let state = make_app_state(auth_cfg).await;
    let app = public_router(state.clone());

    let admin_tok = mint_test_jwt(&signer, "admin", "jti-sec-adm", true, None);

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
        "acme-editor",
        "jti-sec-acme-rw",
        false,
        Some(WarpAccess {
            orgs: acme_rw_orgs,
            networks: BTreeMap::new(),
        }),
    );

    let mut acme_admin_orgs = BTreeMap::new();
    acme_admin_orgs.insert("acme".into(), ReadWriteAdmin::full());
    let acme_admin_tok = mint_test_jwt(
        &signer,
        "acme-admin",
        "jti-sec-acme-admin",
        false,
        Some(WarpAccess {
            orgs: acme_admin_orgs,
            networks: BTreeMap::new(),
        }),
    );

    // Create two orgs + two networks.
    let mut net_ids = std::collections::HashMap::new();
    let mut org_ids = std::collections::HashMap::new();
    for (name, slug, net_name) in [("Acme", "acme", "acme-net"), ("Beta", "beta", "beta-net")] {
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
        let org_v = read_json(resp).await;
        org_ids.insert(slug, org_v["id"].as_str().unwrap().to_string());

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/admin/networks")
                    .header("Authorization", format!("Bearer {admin_tok}"))
                    .header("Content-Type", "application/json")
                    .body(Body::from(
                        json!({ "org": slug, "name": net_name }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        let net_v = read_json(resp).await;
        net_ids.insert(slug, net_v["id"].as_str().unwrap().to_string());
    }

    let acme_net = net_ids["acme"].clone();
    let beta_net = net_ids["beta"].clone();
    let ep_acme = "a".repeat(64);
    let ep_beta = "b".repeat(64);

    // Register one device in acme-net and one in beta-net.
    for (ep, org, net, host) in [
        (&ep_acme, "acme", &acme_net, "acme-box"),
        (&ep_beta, "beta", &beta_net, "beta-box"),
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/admin/devices/register")
                    .header("Authorization", format!("Bearer {admin_tok}"))
                    .header("Content-Type", "application/json")
                    .body(Body::from(
                        json!({
                            "endpoint_id": ep,
                            "organization_id": org,
                            "network_id": net,
                            "hostname": host
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    // Create one edge in beta.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/edges")
                .header("Authorization", format!("Bearer {admin_tok}"))
                .header("Content-Type", "application/json")
                .body(Body::from(
                    json!({ "org": "beta", "name": "beta-edge", "domain": "beta.edge" })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let beta_edge_id = read_json(resp).await["edge"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // C2: cross-tenant network injection rejected on ssh-policies, groups, posture rules, firewall policies.
    for (uri, body) in [
        (
            "/api/v1/admin/ssh-policies",
            json!({ "org": "acme", "network": beta_net, "name": "p1", "src": "*", "dst": "*" }),
        ),
        (
            "/api/v1/admin/groups",
            json!({ "org": "acme", "network": beta_net, "name": "g1" }),
        ),
        (
            "/api/v1/admin/groups",
            json!({ "org": "acme", "network": acme_net, "name": "g2", "endpoints": [ep_beta] }),
        ),
        (
            "/api/v1/admin/posture/rules",
            json!({ "org": "acme", "network": beta_net, "name": "r1", "expression": "true" }),
        ),
        (
            "/api/v1/admin/policies",
            json!({
                "org": "acme",
                "network": beta_net,
                "name": "fw1",
                "action": "allow",
                "src": "*",
                "dst": "*"
            }),
        ),
        (
            "/api/v1/admin/domains",
            json!({ "org": "acme", "domain": "evil.acme.test", "edge": beta_edge_id }),
        ),
        (
            "/api/v1/admin/tunnels",
            json!({ "endpoint": ep_acme, "local_port": 8080, "subdomain": "app", "edge": beta_edge_id }),
        ),
        (
            "/api/v1/admin/routes/subnets",
            json!({ "network": acme_net, "endpoint": ep_beta, "cidr": "10.99.0.0/24" }),
        ),
        (
            "/api/v1/admin/routes/hostnames",
            json!({ "network": acme_net, "endpoint": ep_beta, "hostname": "db.int", "target_ip": "10.99.0.2" }),
        ),
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(uri)
                    .header("Authorization", format!("Bearer {acme_rw_tok}"))
                    .header("Content-Type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "expected 404 for cross-tenant injection on {uri} with {body}"
        );
    }

    // Create resources in both acme and beta to verify cross-tenant list filtering & network-scoped listing.
    let mut tunnel_ids = std::collections::HashMap::new();
    for (slug, ep, net, sub) in [
        ("acme", &ep_acme, &acme_net, "acme-app"),
        ("beta", &ep_beta, &beta_net, "beta-app"),
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/admin/tunnels")
                    .header("Authorization", format!("Bearer {admin_tok}"))
                    .header("Content-Type", "application/json")
                    .body(Body::from(
                        json!({ "endpoint": ep, "local_port": 8080, "subdomain": sub }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        let tid = read_json(resp).await["id"].as_str().unwrap().to_string();
        tunnel_ids.insert(slug, tid.clone());

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/admin/tunnels/{tid}/rules"))
                    .header("Authorization", format!("Bearer {admin_tok}"))
                    .header("Content-Type", "application/json")
                    .body(Body::from(
                        json!({ "kind": "path", "match_pattern": "/api/*", "target_port": 8081 })
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);

        for (uri, payload) in [
            (
                "/api/v1/admin/routes/subnets",
                json!({ "network": net, "endpoint": ep, "cidr": format!("10.{}.0.0/24", if slug == "acme" { 10 } else { 20 }) }),
            ),
            (
                "/api/v1/admin/routes/hostnames",
                json!({ "network": net, "endpoint": ep, "hostname": format!("{slug}.internal"), "target_ip": "10.0.0.5" }),
            ),
            (
                "/api/v1/admin/serves",
                json!({ "endpoint": ep, "local_port": 3000, "hostname": format!("{slug}-svc") }),
            ),
            ("/api/v1/admin/enroll-tokens", json!({ "network": net })),
            (
                "/api/v1/admin/policies",
                json!({ "org": slug, "network": net, "name": format!("{slug}-fw"), "action": "allow", "src": "*", "dst": "*" }),
            ),
            (
                "/api/v1/admin/ssh-policies",
                json!({ "org": slug, "network": net, "name": format!("{slug}-ssh"), "src": "*", "dst": "*" }),
            ),
            (
                "/api/v1/admin/posture/rules",
                json!({ "org": slug, "network": net, "name": format!("{slug}-pos"), "expression": "true" }),
            ),
            (
                "/api/v1/admin/groups",
                json!({ "org": slug, "network": net, "name": format!("{slug}-grp"), "endpoints": [ep] }),
            ),
        ] {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(uri)
                        .header("Authorization", format!("Bearer {admin_tok}"))
                        .header("Content-Type", "application/json")
                        .body(Body::from(payload.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::CREATED, "seed {uri} for {slug}");
        }
    }

    // C3: acme reader sees only acme's tunnel-rules, subnet-routes, hostname-routes; querying beta returns 403.
    for (uri, key) in [
        ("/api/v1/admin/tunnels/rules", "rules"),
        ("/api/v1/admin/routes/subnets", "subnet_routes"),
        ("/api/v1/admin/routes/hostnames", "hostname_routes"),
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .header("Authorization", format!("Bearer {acme_rw_tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "list {uri}");
        let v = read_json(resp).await;
        assert_eq!(v[key].as_array().unwrap().len(), 1, "filtered {uri}");
    }

    for forbidden_uri in [
        format!("/api/v1/admin/tunnels/rules?tunnel={}", tunnel_ids["beta"]),
        format!("/api/v1/admin/routes/subnets?network={beta_net}"),
        format!("/api/v1/admin/routes/hostnames?network={beta_net}"),
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&forbidden_uri)
                    .header("Authorization", format!("Bearer {acme_rw_tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "uri={forbidden_uri}");
    }

    // C3: policies/diff & policies/drift without org rejected for non-admin.
    for uri in [
        "/api/v1/admin/policies/diff",
        "/api/v1/admin/policies/drift",
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(uri)
                    .header("Authorization", format!("Bearer {acme_rw_tok}"))
                    .header("Content-Type", "application/json")
                    .body(Body::from(
                        json!({ "content": r#"{"version":1,"rules":[]}"# }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "no-org {uri}");
    }

    // M2: network-scoped token lists only acme-net resources across all 8 endpoints.
    let mut acme_net_read = BTreeMap::new();
    acme_net_read.insert(
        "acme-net".into(),
        ReadWriteAdmin {
            read: true,
            write: false,
            admin: false,
        },
    );
    let net_tok = mint_test_jwt(
        &signer,
        "net-reader",
        "jti-sec-net-read",
        false,
        Some(WarpAccess {
            orgs: BTreeMap::new(),
            networks: acme_net_read,
        }),
    );
    for (uri, key) in [
        ("/api/v1/admin/devices", "devices"),
        ("/api/v1/admin/enroll-tokens", "enrollment_tokens"),
        ("/api/v1/admin/tunnels", "tunnels"),
        ("/api/v1/admin/serves", "serves"),
        ("/api/v1/admin/policies", "policies"),
        ("/api/v1/admin/ssh-policies", "ssh_policies"),
        ("/api/v1/admin/posture/rules", "posture_rules"),
        ("/api/v1/admin/groups", "groups"),
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .header("Authorization", format!("Bearer {net_tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "net-scoped {uri}");
        let v = read_json(resp).await;
        assert_eq!(
            v[key].as_array().unwrap().len(),
            1,
            "net-scoped token must see exactly 1 item on {uri}"
        );
    }

    // H1: ssh-sessions/{id}/kill rejects unauthorized body.endpoint_id.
    let ssh_sid = uuid::Uuid::now_v7();
    sqlx::query(
        "INSERT INTO ssh_sessions (id, organization_id, network_id, src_endpoint_id, dst_endpoint_id, target_user, status) \
         VALUES ($1, $2, $3, $4, $4, 'root', 'active')",
    )
    .bind(ssh_sid.to_string())
    .bind(&org_ids["acme"])
    .bind(&acme_net)
    .bind(&ep_acme)
    .execute(&state.pool)
    .await
    .unwrap();

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/admin/ssh-sessions/{ssh_sid}/kill"))
                .header("Authorization", format!("Bearer {acme_rw_tok}"))
                .header("Content-Type", "application/json")
                .body(Body::from(json!({ "endpoint_id": ep_beta }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let status_after_reject: String =
        sqlx::query_scalar("SELECT status FROM ssh_sessions WHERE id = $1")
            .bind(ssh_sid.to_string())
            .fetch_one(&state.pool)
            .await
            .unwrap();
    assert_eq!(status_after_reject, "active");

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/admin/ssh-sessions/{ssh_sid}/kill"))
                .header("Authorization", format!("Bearer {acme_rw_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // H3: org-admin cannot create a global admin via invite_user; invalid role rejected.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/users")
                .header("Authorization", format!("Bearer {acme_admin_tok}"))
                .header("Content-Type", "application/json")
                .body(Body::from(
                    json!({ "name": "Bad", "email": "bad@acme.test", "role": "superadmin", "org": "acme" })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/users")
                .header("Authorization", format!("Bearer {acme_admin_tok}"))
                .header("Content-Type", "application/json")
                .body(Body::from(
                    json!({ "name": "OrgAdm", "email": "orgadm@acme.test", "role": "admin", "org": "acme" })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let invited = read_json(resp).await;
    let uid = invited["id"].as_str().unwrap();
    assert_eq!(invited["role"], "member");
    let db_user_role: String = sqlx::query_scalar(r#"SELECT role FROM "user" WHERE id = $1"#)
        .bind(uid)
        .fetch_one(&state.pool)
        .await
        .unwrap();
    assert_eq!(db_user_role, "member");
    let db_member_role: String = sqlx::query_scalar("SELECT role FROM member WHERE user_id = $1")
        .bind(uid)
        .fetch_one(&state.pool)
        .await
        .unwrap();
    assert_eq!(db_member_role, "admin");
}

#[tokio::test]
async fn token_hardening_audiences_atomic_rotation_and_transitive_parent_jti() {
    let dir = tempfile::tempdir().unwrap();
    let (auth_cfg, signer) = build_auth_fixture(&dir);
    let state = make_app_state(auth_cfg).await;
    let app = public_router(state.clone());

    let admin_tok = mint_test_jwt(&signer, "admin", "jti-tok-adm", true, None);
    let mut prod_orgs = BTreeMap::new();
    prod_orgs.insert(
        "prod*".into(),
        ReadWriteAdmin {
            read: true,
            write: true,
            admin: false,
        },
    );
    let alice_parent_jti = "jti-alice-root";
    let alice_tok = mint_test_jwt(
        &signer,
        "alice",
        alice_parent_jti,
        false,
        Some(WarpAccess {
            orgs: prod_orgs,
            networks: BTreeMap::new(),
        }),
    );

    // H4: non-admin cannot mint cross-service audiences.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/tokens")
                .header("Authorization", format!("Bearer {alice_tok}"))
                .header("Content-Type", "application/json")
                .body(Body::from(
                    json!({ "name": "cross", "audiences": ["bank"], "ttl_seconds": 600 })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // L1: non-admin SSH key with admin: true -> 403; prefix-glob narrowing "prod-eu*" is preserved.
    let key_path = dir.path().join("id_ed25519");
    assert!(
        Command::new("ssh-keygen")
            .args(["-t", "ed25519", "-N", "", "-C", "alice@test", "-f"])
            .arg(&key_path)
            .status()
            .unwrap()
            .success()
    );
    let pubkey = std::fs::read_to_string(key_path.with_extension("pub")).unwrap();

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/ssh-keys")
                .header("Authorization", format!("Bearer {alice_tok}"))
                .header("Content-Type", "application/json")
                .body(Body::from(
                    json!({ "name": "adm-try", "public_key": pubkey, "admin": true }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/ssh-keys")
                .header("Authorization", format!("Bearer {alice_tok}"))
                .header("Content-Type", "application/json")
                .body(Body::from(
                    json!({
                        "name": "eu-narrow",
                        "public_key": pubkey,
                        "permissions": {
                            "orgs": {
                                "prod-eu*": { "read": true, "write": false, "admin": false }
                            }
                        }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let created_key = read_json(resp).await;
    let stored_perms: String =
        sqlx::query_scalar("SELECT permissions_json FROM user_ssh_keys WHERE id = $1")
            .bind(created_key["id"].as_str().unwrap())
            .fetch_one(&state.pool)
            .await
            .unwrap();
    let parsed_perms: WarpAccess = serde_json::from_str(&stored_perms).unwrap();
    assert!(
        parsed_perms.orgs.contains_key("prod-eu*"),
        "prefix-glob narrowing prod-eu* must not be stripped"
    );

    // M3 + H2: Token A (alice_tok) mints Token B (narrower perms), Token B mints Token C.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/tokens")
                .header("Authorization", format!("Bearer {alice_tok}"))
                .header("Content-Type", "application/json")
                .body(Body::from(
                    json!({
                        "name": "tok-b",
                        "ttl_seconds": 3600,
                        "permissions": {
                            "orgs": {
                                "prod-eu*": { "read": true, "write": false, "admin": false }
                            }
                        }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let tok_b = read_json(resp).await;
    let tok_b_str = tok_b["token"].as_str().unwrap().to_string();
    let tok_b_jti = tok_b["jti"].as_str().unwrap().to_string();

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/tokens")
                .header("Authorization", format!("Bearer {tok_b_str}"))
                .header("Content-Type", "application/json")
                .body(Body::from(
                    json!({ "name": "tok-c", "ttl_seconds": 1800 }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let tok_c = read_json(resp).await;
    let tok_c_str = tok_c["token"].as_str().unwrap().to_string();
    let tok_c_jti = tok_c["jti"].as_str().unwrap().to_string();

    // Rotate Token C using admin_tok: replacement MUST preserve Token C's non-admin & prod-eu*:read perms.
    let (r1, r2) = tokio::join!(
        app.clone().oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/tokens/{tok_c_jti}/rotate"))
                .header("Authorization", format!("Bearer {admin_tok}"))
                .body(Body::empty())
                .unwrap(),
        ),
        app.clone().oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/tokens/{tok_c_jti}/rotate"))
                .header("Authorization", format!("Bearer {admin_tok}"))
                .body(Body::empty())
                .unwrap(),
        ),
    );
    let r1 = r1.unwrap();
    let r2 = r2.unwrap();
    let statuses = [r1.status(), r2.status()];
    assert!(
        statuses.contains(&StatusCode::OK) && statuses.contains(&StatusCode::CONFLICT),
        "atomic concurrent rotate must yield one 200 and one 409, got {statuses:?}"
    );
    let ok_resp = if r1.status() == StatusCode::OK {
        r1
    } else {
        r2
    };
    let tok_d = read_json(ok_resp).await;
    let tok_d_str = tok_d["token"].as_str().unwrap().to_string();
    let tok_d_jti = tok_d["jti"].as_str().unwrap().to_string();

    // Verify rotated Token D is NOT escalated to admin (admin rotated it, but D stays non-admin).
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/auth/whoami")
                .header("Authorization", format!("Bearer {tok_d_str}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let who_d = read_json(resp).await;
    assert_eq!(who_d["admin"], false);

    // Old Token C is revoked and cannot be rotated again -> 409.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/tokens/{tok_c_jti}/rotate"))
                .header("Authorization", format!("Bearer {admin_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CONFLICT);
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/auth/whoami")
                .header("Authorization", format!("Bearer {tok_c_str}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Expired token cannot be rotated -> 409.
    sqlx::query(
        "INSERT INTO auth_tokens (jti, name, subject, expires_at, revoked, created_at) \
         VALUES ('expired-jti', 'old', 'alice', 1, 0, 1)",
    )
    .execute(&state.pool)
    .await
    .unwrap();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/tokens/expired-jti/rotate")
                .header("Authorization", format!("Bearer {admin_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CONFLICT);

    // Non-admin caller with narrower perms cannot rotate wider-perm token of same subject -> 403.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/tokens")
                .header("Authorization", format!("Bearer {alice_tok}"))
                .header("Content-Type", "application/json")
                .body(Body::from(
                    json!({ "name": "wide-alice", "ttl_seconds": 600 }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let wide_jti = read_json(resp).await["jti"].as_str().unwrap().to_string();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/tokens/{wide_jti}/rotate"))
                .header("Authorization", format!("Bearer {tok_d_str}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // M3: Revoking root Token A cascades transitively through Token B -> Token D!
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!("/api/v1/tokens/{alice_parent_jti}"))
                .header("Authorization", format!("Bearer {admin_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    for (label, tok) in [("tok_b", &tok_b_str), ("tok_d", &tok_d_str)] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/auth/whoami")
                    .header("Authorization", format!("Bearer {tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "transitive parent revocation must reject {label}"
        );
    }

    // Also verify tok_b_jti and tok_d_jti report revoked via is_jti_revoked_chain,
    // plus cycle & depth > 16 fail-closed behavior.
    assert!(
        warp::server::control::user_auth::is_jti_revoked_chain(&state.pool, &tok_b_jti)
            .await
            .unwrap()
    );
    assert!(
        warp::server::control::user_auth::is_jti_revoked_chain(&state.pool, &tok_d_jti)
            .await
            .unwrap()
    );

    // Cycle: cyc-a -> cyc-b -> cyc-a => fail closed (true).
    sqlx::query(
        "INSERT INTO auth_tokens (jti, name, subject, expires_at, revoked, created_at, parent_jti) \
         VALUES ('cyc-a', 'c', 'u', 9999999999, 0, 1, 'cyc-b'), \
                ('cyc-b', 'c', 'u', 9999999999, 0, 1, 'cyc-a')",
    )
    .execute(&state.pool)
    .await
    .unwrap();
    assert!(
        warp::server::control::user_auth::is_jti_revoked_chain(&state.pool, "cyc-a")
            .await
            .unwrap()
    );

    // Depth > 16 chain => fail closed (true).
    for i in 0..18 {
        let parent = if i == 17 {
            None
        } else {
            Some(format!("deep-{}", i + 1))
        };
        sqlx::query(
            "INSERT INTO auth_tokens (jti, name, subject, expires_at, revoked, created_at, parent_jti) \
             VALUES ($1, 'd', 'u', 9999999999, 0, 1, $2)",
        )
        .bind(format!("deep-{i}"))
        .bind(parent)
        .execute(&state.pool)
        .await
        .unwrap();
    }
    assert!(
        warp::server::control::user_auth::is_jti_revoked_chain(&state.pool, "deep-0")
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn purge_expired_ephemera_preserves_referenced_parent_jti_chains() {
    let dir = tempfile::tempdir().unwrap();
    let (auth_cfg, _signer) = build_auth_fixture(&dir);
    let state = make_app_state(auth_cfg).await;
    let now = Timestamp::now().as_second();

    // Seed an expired revoked root -> expired mid -> unexpired child token chain.
    for (jti, exp, rev, parent) in [
        ("tok-root", now - 120, 1, None),
        ("tok-mid", now - 60, 0, Some("tok-root")),
        ("tok-leaf", now + 3600, 0, Some("tok-mid")),
        // Expired revoked root referenced by an active SSH key.
        ("ssh-root", now - 120, 1, None),
        ("ssh-parent", now - 60, 0, Some("ssh-root")),
        // Expired parent referenced only by an expired SSH key (must be purged).
        ("dead-ssh-parent", now - 60, 1, None),
        // Unreferenced expired token (must be purged).
        ("orphan-expired", now - 60, 0, None),
    ] {
        sqlx::query(
            "INSERT INTO auth_tokens (jti, name, subject, expires_at, revoked, created_at, parent_jti) \
             VALUES ($1, 't', 'alice', $2, $3, $4, $5)",
        )
        .bind(jti)
        .bind(exp)
        .bind(rev)
        .bind(now - 300)
        .bind(parent)
        .execute(&state.pool)
        .await
        .unwrap();
    }

    sqlx::query(
        "INSERT INTO user_ssh_keys \
         (id, subject, name, public_key, fingerprint, permissions_json, admin, created_at, parent_jti, expires_at) \
         VALUES ('k-active', 'alice', 'active', 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIactive', 'SHA256:active', '{}', 0, $1, 'ssh-parent', $2), \
                ('k-expired', 'alice', 'expired', 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIexpired', 'SHA256:expired', '{}', 0, $1, 'dead-ssh-parent', $3)",
    )
    .bind(now - 300)
    .bind(now + 3600)
    .bind(now - 10)
    .execute(&state.pool)
    .await
    .unwrap();

    state.purge_expired_ephemera().await.unwrap();

    let remaining: Vec<(String,)> = sqlx::query_as("SELECT jti FROM auth_tokens ORDER BY jti")
        .fetch_all(&state.pool)
        .await
        .unwrap();
    let remaining_ids: Vec<&str> = remaining.iter().map(|(s,)| s.as_str()).collect();
    assert_eq!(
        remaining_ids,
        vec!["ssh-parent", "ssh-root", "tok-leaf", "tok-mid", "tok-root"]
    );
    assert!(
        warp::server::control::user_auth::is_jti_revoked_chain(&state.pool, "tok-leaf")
            .await
            .unwrap()
    );
    assert!(
        warp::server::control::user_auth::is_jti_revoked_chain(&state.pool, "ssh-parent")
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn rotate_legacy_token_without_stored_permissions_fails_closed_unless_self() {
    let dir = tempfile::tempdir().unwrap();
    let (auth_cfg, signer) = build_auth_fixture(&dir);
    let state = make_app_state(auth_cfg).await;
    let app = public_router(state.clone());

    let now = unix_now() as i64;
    let admin_tok = mint_test_jwt(&signer, "admin", "jti-legacy-admin", true, None);
    let mut org_rw = BTreeMap::new();
    org_rw.insert(
        "acme".to_string(),
        ReadWriteAdmin {
            read: true,
            write: true,
            admin: false,
        },
    );
    let legacy_jti = "jti-pre0005-legacy";
    let legacy_tok = mint_test_jwt(
        &signer,
        "alice",
        legacy_jti,
        false,
        Some(WarpAccess {
            orgs: org_rw.clone(),
            networks: BTreeMap::new(),
        }),
    );
    let other_alice_tok = mint_test_jwt(
        &signer,
        "alice",
        "jti-alice-other",
        false,
        Some(WarpAccess {
            orgs: org_rw,
            networks: BTreeMap::new(),
        }),
    );

    // Insert pre-0005 row with permissions_json = NULL and admin = 0.
    sqlx::query(
        "INSERT INTO auth_tokens (jti, name, subject, expires_at, revoked, created_at, admin, permissions_json) \
         VALUES ($1, 'legacy', 'alice', $2, 0, $3, 0, NULL)",
    )
    .bind(legacy_jti)
    .bind(now + 3600)
    .bind(now)
    .execute(&state.pool)
    .await
    .unwrap();

    // Non-self rotation by admin and by another token of same subject must return 409 without revoking.
    for (label, tok) in [("admin", &admin_tok), ("other-alice", &other_alice_tok)] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/tokens/{legacy_jti}/rotate"))
                    .header("Authorization", format!("Bearer {tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CONFLICT, "non-self {label}");
        let rev: i64 = sqlx::query_scalar("SELECT revoked FROM auth_tokens WHERE jti = $1")
            .bind(legacy_jti)
            .fetch_one(&state.pool)
            .await
            .unwrap();
        assert_eq!(
            rev, 0,
            "legacy token must remain active after 409 ({label})"
        );
    }

    // Self-rotation preserves verified JWT claims and persists them to the replacement row.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/tokens/{legacy_jti}/rotate"))
                .header("Authorization", format!("Bearer {legacy_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let rotated = read_json(resp).await;
    let new_tok = rotated["token"].as_str().unwrap().to_string();
    let new_jti = rotated["jti"].as_str().unwrap().to_string();

    let (stored_admin, stored_perms): (i64, Option<String>) =
        sqlx::query_as("SELECT admin, permissions_json FROM auth_tokens WHERE jti = $1")
            .bind(&new_jti)
            .fetch_one(&state.pool)
            .await
            .unwrap();
    assert_eq!(stored_admin, 0);
    let parsed: WarpAccess = serde_json::from_str(stored_perms.as_deref().unwrap()).unwrap();
    assert!(parsed.orgs.get("acme").is_some_and(|p| p.read && p.write));

    let verified = signer.verify(&new_tok).unwrap();
    assert!(!verified.servworks.admin);
    assert!(
        verified
            .servworks
            .warp
            .as_ref()
            .and_then(|w| w.orgs.get("acme"))
            .is_some_and(|p| p.read && p.write)
    );

    // Self-rotation of a legacy admin token preserves admin=true.
    let legacy_admin_jti = "jti-pre0005-admin";
    let legacy_admin_tok = mint_test_jwt(&signer, "root", legacy_admin_jti, true, None);
    sqlx::query(
        "INSERT INTO auth_tokens (jti, name, subject, expires_at, revoked, created_at, admin, permissions_json) \
         VALUES ($1, 'legacy-admin', 'root', $2, 0, $3, 0, NULL)",
    )
    .bind(legacy_admin_jti)
    .bind(now + 3600)
    .bind(now)
    .execute(&state.pool)
    .await
    .unwrap();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/tokens/{legacy_admin_jti}/rotate"))
                .header("Authorization", format!("Bearer {legacy_admin_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let rotated_admin = read_json(resp).await;
    let new_admin_tok = rotated_admin["token"].as_str().unwrap();
    let verified_admin = signer.verify(new_admin_tok).unwrap();
    assert!(verified_admin.servworks.admin);
}

#[tokio::test]
async fn network_scoped_write_authz_and_deleted_device_ssh_kill() {
    let dir = tempfile::tempdir().unwrap();
    let (auth_cfg, signer) = build_auth_fixture(&dir);
    let state = make_app_state(auth_cfg).await;
    let app = public_router(state.clone());

    let admin_tok = mint_test_jwt(&signer, "admin", "jti-netw-admin", true, None);

    // Seed org acme with two networks (net-a, net-b) and one device in net-a.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/orgs")
                .header("Authorization", format!("Bearer {admin_tok}"))
                .header("Content-Type", "application/json")
                .body(Body::from(
                    json!({ "name": "Acme", "slug": "acme" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let org_id = read_json(resp).await["id"].as_str().unwrap().to_string();

    let mut net_ids = std::collections::HashMap::new();
    for name in ["net-a", "net-b"] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/admin/networks")
                    .header("Authorization", format!("Bearer {admin_tok}"))
                    .header("Content-Type", "application/json")
                    .body(Body::from(
                        json!({ "org": "acme", "name": name }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        net_ids.insert(
            name,
            read_json(resp).await["id"].as_str().unwrap().to_string(),
        );
    }
    let net_a = net_ids["net-a"].clone();
    let net_b = net_ids["net-b"].clone();
    let ep_a = "c".repeat(64);
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/devices/register")
                .header("Authorization", format!("Bearer {admin_tok}"))
                .header("Content-Type", "application/json")
                .body(Body::from(
                    json!({
                        "endpoint_id": ep_a,
                        "organization_id": "acme",
                        "network_id": net_a,
                        "hostname": "box-a"
                    })
                    .to_string(),
                ))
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
                .uri("/api/v1/admin/tunnels")
                .header("Authorization", format!("Bearer {admin_tok}"))
                .header("Content-Type", "application/json")
                .body(Body::from(
                    json!({ "endpoint": ep_a, "local_port": 8080, "subdomain": "neta-app" })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let tid = read_json(resp).await["id"].as_str().unwrap().to_string();

    // Mint a network-scoped write token for net-a only (no org permissions).
    let mut net_a_rw = BTreeMap::new();
    net_a_rw.insert(
        net_a.clone(),
        ReadWriteAdmin {
            read: true,
            write: true,
            admin: false,
        },
    );
    let net_a_tok = mint_test_jwt(
        &signer,
        "net-a-writer",
        "jti-neta-rw",
        false,
        Some(WarpAccess {
            orgs: BTreeMap::new(),
            networks: net_a_rw,
        }),
    );

    // Network-scoped token can add AND delete tunnel rules on net-a's tunnel.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/admin/tunnels/{tid}/rules"))
                .header("Authorization", format!("Bearer {net_a_tok}"))
                .header("Content-Type", "application/json")
                .body(Body::from(
                    json!({ "kind": "path", "match_pattern": "/v1/*", "target_port": 8081 })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let rule_id = read_json(resp).await["id"].as_str().unwrap().to_string();

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!("/api/v1/admin/tunnels/rules/{rule_id}"))
                .header("Authorization", format!("Bearer {net_a_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Network-scoped token can create & delete group, posture rule, policy, and SSH policy in net-a.
    for (create_uri, delete_prefix, body) in [
        (
            "/api/v1/admin/groups",
            "/api/v1/admin/groups",
            json!({ "org": "acme", "network": net_a, "name": "grp-a", "endpoints": [ep_a] }),
        ),
        (
            "/api/v1/admin/posture/rules",
            "/api/v1/admin/posture/rules",
            json!({ "org": "acme", "network": net_a, "name": "pos-a", "expression": "true" }),
        ),
        (
            "/api/v1/admin/policies",
            "/api/v1/admin/policies",
            json!({ "org": "acme", "network": net_a, "name": "pol-a", "action": "allow", "src": "*", "dst": "*" }),
        ),
        (
            "/api/v1/admin/ssh-policies",
            "/api/v1/admin/ssh-policies",
            json!({ "org": "acme", "network": net_a, "name": "ssh-a", "src": "*", "dst": "*" }),
        ),
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(create_uri)
                    .header("Authorization", format!("Bearer {net_a_tok}"))
                    .header("Content-Type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED, "create {create_uri}");
        let created_id = read_json(resp).await["id"].as_str().unwrap().to_string();

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("{delete_prefix}/{created_id}"))
                    .header("Authorization", format!("Bearer {net_a_tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "delete {delete_prefix}");
    }

    // Same net-a token is rejected with 403 when targeting net-b.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/policies")
                .header("Authorization", format!("Bearer {net_a_tok}"))
                .header("Content-Type", "application/json")
                .body(Body::from(
                    json!({ "org": "acme", "network": net_b, "name": "pol-b", "action": "allow", "src": "*", "dst": "*" })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // kill_ssh_session falls back to org write authz when dst_endpoint_id is already deleted.
    let mut org_rw = BTreeMap::new();
    org_rw.insert(
        "acme".to_string(),
        ReadWriteAdmin {
            read: true,
            write: true,
            admin: false,
        },
    );
    let org_rw_tok = mint_test_jwt(
        &signer,
        "acme-writer",
        "jti-acme-org-rw",
        false,
        Some(WarpAccess {
            orgs: org_rw,
            networks: BTreeMap::new(),
        }),
    );
    let orphan_sid = uuid::Uuid::now_v7();
    let deleted_ep = "d".repeat(64);
    sqlx::query(
        "INSERT INTO ssh_sessions (id, organization_id, network_id, src_endpoint_id, dst_endpoint_id, target_user, status) \
         VALUES ($1, $2, $3, $4, $4, 'root', 'active')",
    )
    .bind(orphan_sid.to_string())
    .bind(&org_id)
    .bind(&net_a)
    .bind(&deleted_ep)
    .execute(&state.pool)
    .await
    .unwrap();

    // Non-org network-only token gets 403 on deleted-device SSH session kill.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/admin/ssh-sessions/{orphan_sid}/kill"))
                .header("Authorization", format!("Bearer {net_a_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Org-write token succeeds instead of getting 404.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/admin/ssh-sessions/{orphan_sid}/kill"))
                .header("Authorization", format!("Bearer {org_rw_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let killed_status: String = sqlx::query_scalar("SELECT status FROM ssh_sessions WHERE id = $1")
        .bind(orphan_sid.to_string())
        .fetch_one(&state.pool)
        .await
        .unwrap();
    assert_eq!(killed_status, "killed");
}
