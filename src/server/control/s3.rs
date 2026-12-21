//! Generic S3 SigV4 HTTP client backed by `oath::s3` for SSH recording offload and audit archives.

use std::time::Duration;

use anyhow::{Context, Result, bail};
use oath::s3::{
    ResolvedS3Credentials, S3Client as OathS3Client, S3Config as OathS3Config, sign_request,
};
use zeroize::Zeroizing;

use crate::server::control::config::S3StorageConfig;

#[derive(Clone)]
enum ClientKind {
    Oath(OathS3Client),
    StaticInMemory {
        endpoint: String,
        bucket: String,
        prefix: String,
        region: String,
        creds: ResolvedS3Credentials,
        http: reqwest::Client,
    },
}

#[derive(Clone)]
pub struct S3Client {
    inner: ClientKind,
}

impl S3Client {
    pub fn from_config(cfg: &S3StorageConfig) -> Result<Self> {
        cfg.validate()?;
        let oath_cfg = OathS3Config {
            endpoint: cfg.endpoint.trim().to_owned(),
            bucket: cfg.bucket.trim().to_owned(),
            prefix: cfg.prefix.trim().trim_matches('/').to_owned(),
            region: cfg.region.trim().to_owned(),
            force_path_style: cfg.force_path_style,
            access_key_file: cfg.access_key_file.clone(),
            secret_key_file: cfg.secret_key_file.clone(),
            credentials_url: cfg.credentials_url.clone(),
            token_file: cfg.token_file.clone(),
            encryption_key_file: None,
            retention_count: None,
        };
        let client = OathS3Client::with_timeout(oath_cfg, Duration::from_secs(60))?;
        Ok(Self {
            inner: ClientKind::Oath(client),
        })
    }

    pub fn from_static(
        endpoint: &str,
        bucket: impl Into<String>,
        prefix: impl Into<String>,
        region: impl Into<String>,
        _force_path_style: bool,
        access_key: impl Into<String>,
        secret_key: impl Into<String>,
    ) -> Result<Self> {
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(30))
            .build()
            .context("build S3 HTTP client")?;
        Ok(Self {
            inner: ClientKind::StaticInMemory {
                endpoint: endpoint.trim().to_owned(),
                bucket: bucket.into(),
                prefix: prefix.into().trim_matches('/').to_owned(),
                region: region.into(),
                creds: ResolvedS3Credentials {
                    access_key: Zeroizing::new(access_key.into()),
                    secret_key: Zeroizing::new(secret_key.into()),
                    session_token: None,
                    expires_at: None,
                },
                http,
            },
        })
    }

    pub fn object_key(&self, rel: &str) -> String {
        match &self.inner {
            ClientKind::Oath(c) => c.config().resolve_key(rel),
            ClientKind::StaticInMemory { prefix, .. } => {
                let rel = rel.trim_start_matches('/');
                if prefix.is_empty() {
                    rel.to_owned()
                } else {
                    format!("{prefix}/{rel}")
                }
            }
        }
    }

    pub async fn put_object(&self, key: &str, body: &[u8], content_type: &str) -> Result<()> {
        match &self.inner {
            ClientKind::Oath(c) => {
                c.put_object_raw(&c.config().bucket, key, body.to_vec(), content_type)
                    .await
            }
            ClientKind::StaticInMemory {
                endpoint,
                bucket,
                region,
                creds,
                http,
                ..
            } => {
                let signed = sign_request(
                    endpoint,
                    region,
                    "PUT",
                    bucket,
                    Some(key),
                    &[],
                    body,
                    creds,
                    oath::token::unix_now(),
                )?;
                let resp = http
                    .put(&signed.url)
                    .header("content-type", content_type)
                    .header("x-amz-content-sha256", &signed.payload_hash)
                    .header("x-amz-date", &signed.amz_date)
                    .header("authorization", &signed.authorization)
                    .body(body.to_vec())
                    .send()
                    .await
                    .with_context(|| format!("S3 PUT {key}"))?;
                let status = resp.status();
                if !status.is_success() {
                    let text = resp.text().await.unwrap_or_default();
                    bail!("S3 PUT {key} failed ({status}): {text}");
                }
                Ok(())
            }
        }
    }

    pub async fn get_object(&self, key: &str) -> Result<Option<Vec<u8>>> {
        match &self.inner {
            ClientKind::Oath(c) => c.get_object_raw(&c.config().bucket, key).await,
            ClientKind::StaticInMemory {
                endpoint,
                bucket,
                region,
                creds,
                http,
                ..
            } => {
                let signed = sign_request(
                    endpoint,
                    region,
                    "GET",
                    bucket,
                    Some(key),
                    &[],
                    &[],
                    creds,
                    oath::token::unix_now(),
                )?;
                let resp = http
                    .get(&signed.url)
                    .header("x-amz-content-sha256", &signed.payload_hash)
                    .header("x-amz-date", &signed.amz_date)
                    .header("authorization", &signed.authorization)
                    .send()
                    .await
                    .with_context(|| format!("S3 GET {key}"))?;
                let status = resp.status();
                if status == reqwest::StatusCode::NOT_FOUND {
                    return Ok(None);
                }
                if !status.is_success() {
                    let text = resp.text().await.unwrap_or_default();
                    bail!("S3 GET {key} failed ({status}): {text}");
                }
                Ok(Some(resp.bytes().await?.to_vec()))
            }
        }
    }
}
