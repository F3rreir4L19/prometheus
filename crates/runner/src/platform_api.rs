//! Read-only clients for official platform scope APIs. They return raw bytes for the offline
//! importer in `scope_engine::platform` and never interpret scope themselves.

use std::{fmt, time::Duration};

use domain::PlatformKind;
use reqwest::{header, Client, StatusCode};
use scope_engine::platform::{valid_external_id, MAX_PLATFORM_PAYLOAD_BYTES};
use serde::Deserialize;
use thiserror::Error;
use tokio::time::{self, Instant};
use url::{Host, Url};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const READ_TIMEOUT: Duration = Duration::from_secs(15);
const WALL_TIMEOUT: Duration = Duration::from_secs(90);
const H1_PAGE_SIZE: usize = 100;
const MAX_PAGES: usize = 100;

#[derive(Debug, Error)]
pub enum PlatformApiError {
    #[error("invalid platform API configuration")]
    Configuration,
    #[error("invalid program identifier")]
    InvalidProgram,
    #[error("platform credentials do not match the platform")]
    Credentials,
    #[error("platform API transport failed")]
    Transport,
    #[error("platform API exceeded the wall-clock limit")]
    WallTimeout,
    #[error("platform API returned HTTP status {0}")]
    Status(u16),
    #[error("platform payload exceeds the 4 MiB limit")]
    PayloadLimit,
    #[error("platform API returned an unexpected format")]
    Format,
    #[error("platform API pagination exceeded {MAX_PAGES} pages")]
    TooManyPages,
}

/// Credentials never appear in `Debug`, errors or reports.
pub enum PlatformCredentials {
    HackerOne { username: String, token: String },
    Bugcrowd { token: String },
    Intigriti { token: String },
}

impl fmt::Debug for PlatformCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let platform = match self {
            Self::HackerOne { .. } => "HackerOne",
            Self::Bugcrowd { .. } => "Bugcrowd",
            Self::Intigriti { .. } => "Intigriti",
        };
        write!(f, "PlatformCredentials::{platform}(<redacted>)")
    }
}

impl PlatformCredentials {
    fn platform(&self) -> PlatformKind {
        match self {
            Self::HackerOne { .. } => PlatformKind::HackerOne,
            Self::Bugcrowd { .. } => PlatformKind::Bugcrowd,
            Self::Intigriti { .. } => PlatformKind::Intigriti,
        }
    }
}

#[derive(Debug)]
pub struct FetchedScope {
    pub payload: Vec<u8>,
    /// API path that was read, without host or credentials.
    pub origin: String,
}

pub struct PlatformApiClient {
    base: Url,
    client: Client,
    credentials: PlatformCredentials,
}

impl PlatformApiClient {
    pub fn new(credentials: PlatformCredentials) -> Result<Self, PlatformApiError> {
        let base = match credentials.platform() {
            PlatformKind::HackerOne => "https://api.hackerone.com/",
            PlatformKind::Bugcrowd => "https://hacker-api.bugcrowd.com/",
            PlatformKind::Intigriti => "https://api.intigriti.com/external/researcher/",
        };
        let base = Url::parse(base).map_err(|_| PlatformApiError::Configuration)?;
        Self::build(base, credentials, true)
    }

    /// An in-process test API may use a numeric HTTP loopback origin.
    pub fn with_loopback(
        base: Url,
        credentials: PlatformCredentials,
    ) -> Result<Self, PlatformApiError> {
        let numeric_loopback = match base.host() {
            Some(Host::Ipv4(addr)) => addr.is_loopback(),
            Some(Host::Ipv6(addr)) => addr.is_loopback(),
            _ => false,
        };
        if base.scheme() != "http"
            || !numeric_loopback
            || !base.username().is_empty()
            || base.password().is_some()
            || !base.path().ends_with('/')
            || base.query().is_some()
            || base.fragment().is_some()
        {
            return Err(PlatformApiError::Configuration);
        }
        Self::build(base, credentials, false)
    }

    fn build(
        base: Url,
        credentials: PlatformCredentials,
        https_only: bool,
    ) -> Result<Self, PlatformApiError> {
        let client = Client::builder()
            .use_rustls_tls()
            .https_only(https_only)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .user_agent("prometheus-worker/0.1")
            .connect_timeout(CONNECT_TIMEOUT)
            .read_timeout(READ_TIMEOUT)
            .build()
            .map_err(|_| PlatformApiError::Configuration)?;
        Ok(Self {
            base,
            client,
            credentials,
        })
    }

    pub fn platform(&self) -> PlatformKind {
        self.credentials.platform()
    }

    pub async fn fetch_scope(&self, program: &str) -> Result<FetchedScope, PlatformApiError> {
        if !valid_external_id(program) {
            return Err(PlatformApiError::InvalidProgram);
        }
        let deadline = Instant::now() + WALL_TIMEOUT;
        time::timeout_at(deadline, self.fetch(program))
            .await
            .map_err(|_| PlatformApiError::WallTimeout)?
    }

    async fn fetch(&self, program: &str) -> Result<FetchedScope, PlatformApiError> {
        match self.platform() {
            PlatformKind::HackerOne => self.fetch_hackerone(program).await,
            PlatformKind::Bugcrowd => {
                let origin = format!("v1/engagements/{program}/scope");
                let payload = self.get(&origin, MAX_PLATFORM_PAYLOAD_BYTES).await?;
                Ok(FetchedScope {
                    payload,
                    origin: format!("api:{origin}"),
                })
            }
            PlatformKind::Intigriti => self.fetch_intigriti(program).await,
        }
    }

    /// Follows `links.next` to the end and merges every page into one `data` array.
    async fn fetch_hackerone(&self, handle: &str) -> Result<FetchedScope, PlatformApiError> {
        #[derive(Deserialize)]
        struct Page {
            data: Vec<serde_json::Value>,
            #[serde(default)]
            links: Option<Links>,
        }
        #[derive(Deserialize)]
        struct Links {
            #[serde(default)]
            next: Option<String>,
        }

        let origin = format!("v1/hackers/programs/{handle}/structured_scopes");
        let mut data = Vec::new();
        let mut budget = MAX_PLATFORM_PAYLOAD_BYTES;
        for number in 1..=MAX_PAGES {
            let path = format!("{origin}?page%5Bnumber%5D={number}&page%5Bsize%5D={H1_PAGE_SIZE}");
            let body = self.get(&path, budget).await?;
            budget -= body.len();
            let page: Page = serde_json::from_slice(&body).map_err(|_| PlatformApiError::Format)?;
            let last = page.data.is_empty()
                || page
                    .links
                    .and_then(|links| links.next)
                    .is_none_or(|next| next.is_empty());
            data.extend(page.data);
            if last {
                let payload = serde_json::to_vec(&serde_json::json!({ "data": data }))
                    .map_err(|_| PlatformApiError::Format)?;
                if payload.len() > MAX_PLATFORM_PAYLOAD_BYTES {
                    return Err(PlatformApiError::PayloadLimit);
                }
                return Ok(FetchedScope {
                    payload,
                    origin: format!("api:{origin}"),
                });
            }
        }
        Err(PlatformApiError::TooManyPages)
    }

    /// Reads the program's current domain version, then that immutable version's content.
    async fn fetch_intigriti(&self, program: &str) -> Result<FetchedScope, PlatformApiError> {
        #[derive(Deserialize)]
        struct Program {
            domains: Version,
        }
        #[derive(Deserialize)]
        struct Version {
            id: String,
        }

        let details = self
            .get(
                &format!("v1/programs/{program}"),
                MAX_PLATFORM_PAYLOAD_BYTES,
            )
            .await?;
        let version = serde_json::from_slice::<Program>(&details)
            .map_err(|_| PlatformApiError::Format)?
            .domains
            .id;
        if !valid_external_id(&version) {
            return Err(PlatformApiError::Format);
        }
        let origin = format!("v1/programs/{program}/domains/{version}");
        let payload = self.get(&origin, MAX_PLATFORM_PAYLOAD_BYTES).await?;
        Ok(FetchedScope {
            payload,
            origin: format!("api:{origin}"),
        })
    }

    async fn get(&self, path: &str, limit: usize) -> Result<Vec<u8>, PlatformApiError> {
        let url = self
            .base
            .join(path)
            .map_err(|_| PlatformApiError::Configuration)?;
        let request = self
            .client
            .get(url)
            .header(header::ACCEPT, "application/json");
        let request = match &self.credentials {
            PlatformCredentials::HackerOne { username, token } => {
                request.basic_auth(username, Some(token))
            }
            PlatformCredentials::Bugcrowd { token } => {
                let token = token.strip_prefix("Token ").unwrap_or(token);
                request.header(header::AUTHORIZATION, format!("Token {token}"))
            }
            PlatformCredentials::Intigriti { token } => request.bearer_auth(token),
        };
        let mut response = request
            .send()
            .await
            .map_err(|_| PlatformApiError::Transport)?;
        if response.status() != StatusCode::OK {
            return Err(PlatformApiError::Status(response.status().as_u16()));
        }
        if response
            .content_length()
            .is_some_and(|length| length > limit as u64)
        {
            return Err(PlatformApiError::PayloadLimit);
        }
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| PlatformApiError::Transport)?
        {
            if body.len() + chunk.len() > limit {
                return Err(PlatformApiError::PayloadLimit);
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use axum::{extract::Query, http::HeaderMap, routing::get, Router};
    use tokio::net::TcpListener;

    use super::*;

    async fn serve(app: Router) -> Url {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await });
        Url::parse(&format!("http://{address}/")).unwrap()
    }

    #[tokio::test]
    async fn hackerone_follows_every_page_and_merges_data() {
        let app = Router::new().route(
            "/v1/hackers/programs/acme/structured_scopes",
            get(
                |Query(query): Query<std::collections::HashMap<String, String>>,
                 headers: HeaderMap| async move {
                    assert!(headers.contains_key(header::AUTHORIZATION));
                    match query.get("page[number]").map(String::as_str) {
                        Some("1") => r#"{"data":[{"id":"1"}],"links":{"next":"page2"}}"#,
                        _ => r#"{"data":[{"id":"2"}],"links":{}}"#,
                    }
                },
            ),
        );
        let client = PlatformApiClient::with_loopback(
            serve(app).await,
            PlatformCredentials::HackerOne {
                username: "researcher".into(),
                token: "synthetic".into(),
            },
        )
        .unwrap();
        let fetched = client.fetch_scope("acme").await.unwrap();
        let merged: serde_json::Value = serde_json::from_slice(&fetched.payload).unwrap();
        assert_eq!(merged["data"].as_array().map(Vec::len), Some(2));
        assert_eq!(merged.get("links"), None);
        assert_eq!(
            fetched.origin,
            "api:v1/hackers/programs/acme/structured_scopes"
        );
    }

    #[tokio::test]
    async fn intigriti_reads_the_current_domain_version() {
        let app = Router::new()
            .route(
                "/v1/programs/prog-1",
                get(|| async { r#"{"id":"prog-1","domains":{"id":"ver-7"}}"# }),
            )
            .route(
                "/v1/programs/prog-1/domains/ver-7",
                get(|headers: HeaderMap| async move {
                    assert_eq!(
                        headers.get(header::AUTHORIZATION).unwrap(),
                        "Bearer synthetic"
                    );
                    r#"{"domains":{"id":"ver-7","content":[]}}"#
                }),
            );
        let client = PlatformApiClient::with_loopback(
            serve(app).await,
            PlatformCredentials::Intigriti {
                token: "synthetic".into(),
            },
        )
        .unwrap();
        let fetched = client.fetch_scope("prog-1").await.unwrap();
        assert_eq!(fetched.origin, "api:v1/programs/prog-1/domains/ver-7");
    }

    #[tokio::test]
    async fn redirects_and_errors_are_not_followed() {
        let app = Router::new().route(
            "/v1/engagements/eng/scope",
            get(|| async {
                (
                    StatusCode::FOUND,
                    [(header::LOCATION, "http://127.0.0.1:1/")],
                )
            }),
        );
        let client = PlatformApiClient::with_loopback(
            serve(app).await,
            PlatformCredentials::Bugcrowd {
                token: "synthetic".into(),
            },
        )
        .unwrap();
        assert!(matches!(
            client.fetch_scope("eng").await,
            Err(PlatformApiError::Status(302))
        ));
        assert!(matches!(
            client.fetch_scope("../admin").await,
            Err(PlatformApiError::InvalidProgram)
        ));
    }

    #[test]
    fn credentials_are_redacted_and_https_is_required() {
        let credentials = PlatformCredentials::Bugcrowd {
            token: "very-secret".into(),
        };
        assert!(!format!("{credentials:?}").contains("very-secret"));
        assert!(PlatformApiClient::with_loopback(
            Url::parse("http://example.test/").unwrap(),
            credentials
        )
        .is_err());
    }
}
