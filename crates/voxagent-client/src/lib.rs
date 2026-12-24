//! Client for voxagent's sealed transport, for VoxCtrl
//! and other Rust clients.
//!
//! ```no_run
//! # async fn demo() -> Result<(), voxagent_client::Error> {
//! use voxagent_client::{Config, QuotePolicy, SealedClient};
//! let client = SealedClient::connect(Config {
//!     base_url: "https://agent.example".into(),
//!     access_token: "eyJ...".into(),
//!     keys: vec![(1, voxagent_crypto::new_dek().unwrap())],
//!     quote_policy: QuotePolicy::DevelopmentTestQuote { measurement: None },
//! })
//! .await?;
//! let res = client.request("GET", "/v1/memories", &[], "").await?;
//! # Ok(()) }
//! ```
//!
//! [`SealedClient::request`] carries any `/v1/*` request; [`SealedClient::events`] streams a
//! run's events. A `session_unknown` answer (the replica restarted or the session expired)
//! makes the client run the handshake again and retry once.

pub mod approvals;
pub mod tdx;
use std::sync::Arc;

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use futures_util::{Stream, StreamExt};
use serde::Deserialize;
use voxagent_crypto::sealed::{
    Direction, InnerRequest, InnerResponse, Opened, Opener, PlainEvent, SealedEvent, SealedFrame,
    Sealer,
};
use voxagent_crypto::session::{self, ReleasedKey, SessionOpen};
use voxagent_crypto::{Dek, wrap};
use zeroize::Zeroizing;

pub use voxagent_crypto;

/// Errors. They never carry keys or content.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Network or HTTP failure.
    #[error("request failed: {0}")]
    Http(String),
    /// The server answered with an error (status, `error.type`, `error.message`).
    #[error("{message}")]
    Server {
        /// HTTP status.
        status: u16,
        /// `error.type`.
        kind: String,
        /// `error.message`, safe to show.
        message: String,
    },
    /// The attestation quote did not verify.
    #[error("the server could not prove what it runs: {0}")]
    Attestation(String),
    /// A sealed message did not open or was malformed.
    #[error("secure channel error")]
    Crypto,
}

/// How to judge the server's quote.
#[derive(Debug, Clone)]
pub enum QuotePolicy {
    /// Accept a development test quote (it proves nothing; never use against production).
    /// Optionally require a measurement string.
    DevelopmentTestQuote {
        /// Required measurement, if any.
        measurement: Option<String>,
    },
    /// A production server: an Intel TDX quote, verified to Intel's root and matched
    /// against the published images ([`tdx`]).
    Tdx(tdx::TdxPolicy),
}

/// Connection settings.
pub struct Config {
    /// Server base URL.
    pub base_url: String,
    /// Access token.
    pub access_token: String,
    /// DEKs to release to the enclave, `(key_version, dek)`; the highest is current. Empty
    /// for a session without content access.
    pub keys: Vec<(u16, Dek)>,
    /// Quote policy.
    pub quote_policy: QuotePolicy,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("base_url", &self.base_url)
            .field("keys", &self.keys.len())
            .field("quote_policy", &self.quote_policy)
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
struct StartReply {
    sid: String,
    enclave_public_key: String,
    build_id: String,
    measurement: String,
    quote: Quote,
}

#[derive(Deserialize)]
struct Quote {
    #[serde(rename = "type")]
    kind: String,
    quote: String,
    /// dstack's runtime event log (JSON), for checking the app's compose hash.
    #[serde(default)]
    event_log: Option<String>,
}

#[derive(Deserialize)]
struct ErrorBody {
    error: ErrorInner,
}

#[derive(Deserialize)]
struct ErrorInner {
    #[serde(default)]
    message: String,
    #[serde(default, rename = "type")]
    kind: String,
}

struct Channel {
    sid: String,
    c2s: Sealer,
    s2c: Arc<Opener>,
    user_id: String,
}

/// A sealed session with a voxagent server.
pub struct SealedClient {
    http: reqwest::Client,
    cfg: Config,
    ch: tokio_lock::Mutex<Arc<Channel>>,
}

impl std::fmt::Debug for SealedClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SealedClient")
            .field("base_url", &self.cfg.base_url)
            .finish_non_exhaustive()
    }
}

mod tokio_lock {
    //! A tiny async-safe mutex over std (held only briefly, never across awaits).
    pub(crate) struct Mutex<T>(std::sync::Mutex<T>);
    impl<T: Clone> Mutex<T> {
        pub(crate) fn new(v: T) -> Self {
            Self(std::sync::Mutex::new(v))
        }
        pub(crate) fn get(&self) -> T {
            self.0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        }
        pub(crate) fn set(&self, v: T) {
            *self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = v;
        }
    }
}

fn http_err(e: &reqwest::Error) -> Error {
    Error::Http(
        if e.is_timeout() {
            "timed out"
        } else if e.is_connect() {
            "could not connect"
        } else if e.is_decode() {
            "unreadable response"
        } else {
            "network error"
        }
        .into(),
    )
}

async fn server_error(res: reqwest::Response) -> Error {
    let status = res.status().as_u16();
    match res.json::<ErrorBody>().await {
        Ok(b) => Error::Server {
            status,
            kind: b.error.kind,
            message: b.error.message,
        },
        Err(_) => Error::Server {
            status,
            kind: String::new(),
            message: format!("The server answered {status}."),
        },
    }
}

async fn verify_quote(
    policy: &QuotePolicy,
    q: &Quote,
    measurement: &str,
    report_data: &[u8; 32],
) -> Result<(), Error> {
    match policy {
        QuotePolicy::DevelopmentTestQuote { measurement: want } => {
            if q.kind != "test" {
                return Err(Error::Attestation(format!(
                    "expected a test quote, got `{}`",
                    q.kind
                )));
            }
            let raw = B64
                .decode(&q.quote)
                .map_err(|_| Error::Attestation("malformed quote".into()))?;
            let prefix = b"VOXAGENT-TEST-QUOTE-V1";
            let mut want_rd = [0u8; 64];
            want_rd[..32].copy_from_slice(report_data);
            if raw.len() != prefix.len() + 64
                || &raw[..prefix.len()] != prefix
                || raw[prefix.len()..] != want_rd
            {
                return Err(Error::Attestation(
                    "the quote does not bind this session".into(),
                ));
            }
            if want.as_deref().is_some_and(|m| m != measurement) {
                return Err(Error::Attestation("unexpected measurement".into()));
            }
            Ok(())
        }
        QuotePolicy::Tdx(p) => {
            if q.kind != "tdx" {
                return Err(Error::Attestation(format!(
                    "expected a TDX quote, got `{}`",
                    q.kind
                )));
            }
            let raw = B64
                .decode(&q.quote)
                .map_err(|_| Error::Attestation("malformed quote".into()))?;
            tdx::check(p, &raw, q.event_log.as_deref(), report_data)
                .await
                .map_err(Error::Attestation)
        }
    }
}

/// Read what a running server's TDX quote says (see [`tdx::measure_quote`]): an entry for
/// `measurements.json` named `name`, and the platform's TCB status. Opens no session.
///
/// # Errors
/// The server could not be reached, or its quote could not be checked.
pub async fn measure(base_url: &str, name: &str) -> Result<(tdx::TdxMeasurement, String), Error> {
    let http = reqwest::Client::new();
    let base = base_url.trim_end_matches('/');
    let mut nonce = [0u8; 32];
    voxagent_crypto::random_bytes(&mut nonce).map_err(|_| Error::Crypto)?;
    let res = http
        .post(format!("{base}/v2/session"))
        .json(&serde_json::json!({"nonce": B64.encode(nonce)}))
        .send()
        .await
        .map_err(|e| http_err(&e))?;
    if !res.status().is_success() {
        return Err(server_error(res).await);
    }
    let start: StartReply = res.json().await.map_err(|e| http_err(&e))?;
    if start.quote.kind != "tdx" {
        return Err(Error::Attestation(format!(
            "expected a TDX quote, got `{}`",
            start.quote.kind
        )));
    }
    let pk = B64
        .decode(&start.enclave_public_key)
        .map_err(|_| Error::Attestation("malformed enclave key".into()))?;
    let raw = B64
        .decode(&start.quote.quote)
        .map_err(|_| Error::Attestation("malformed quote".into()))?;
    let rd = session::report_data(&nonce, &pk, &start.build_id);
    tdx::measure_quote(&raw, start.quote.event_log.as_deref(), &rd, name)
        .await
        .map_err(Error::Attestation)
}

impl SealedClient {
    /// Verify the server and open a session.
    pub async fn connect(cfg: Config) -> Result<Self, Error> {
        let http = reqwest::Client::new();
        let ch = handshake(&http, &cfg).await?;
        Ok(Self {
            http,
            cfg,
            ch: tokio_lock::Mutex::new(Arc::new(ch)),
        })
    }

    /// The account id the server resolved from the access token.
    pub fn user_id(&self) -> String {
        self.ch.get().user_id.clone()
    }

    /// The session id.
    pub fn session_id(&self) -> String {
        self.ch.get().sid.clone()
    }

    async fn reconnect(&self) -> Result<Arc<Channel>, Error> {
        let ch = Arc::new(handshake(&self.http, &self.cfg).await?);
        self.ch.set(ch.clone());
        Ok(ch)
    }

    async fn send(&self, ch: &Channel, inner: &InnerRequest) -> Result<reqwest::Response, Error> {
        let pt = Zeroizing::new(serde_json::to_vec(inner).map_err(|_| Error::Crypto)?);
        let frame = ch.c2s.frame(&pt).map_err(|_| Error::Crypto)?;
        self.http
            .post(format!(
                "{}/v2/sealed",
                self.cfg.base_url.trim_end_matches('/')
            ))
            .json(&frame)
            .send()
            .await
            .map_err(|e| http_err(&e))
    }

    async fn send_retrying(
        &self,
        inner: &InnerRequest,
    ) -> Result<(Arc<Channel>, reqwest::Response), Error> {
        let ch = self.ch.get();
        let res = self.send(&ch, inner).await?;
        if res.status() == 401 {
            let e = server_error(res).await;
            if matches!(&e, Error::Server { kind, .. } if kind == "session_unknown") {
                let ch = self.reconnect().await?;
                let res = self.send(&ch, inner).await?;
                return Ok((ch, res));
            }
            return Err(e);
        }
        Ok((ch, res))
    }

    /// Send one `/v1/*` request and return the server's response (any status).
    pub async fn request(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> Result<InnerResponse, Error> {
        let inner = InnerRequest {
            method: method.into(),
            path: path.into(),
            headers: headers
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect(),
            body: body.into(),
        };
        let (ch, res) = self.send_retrying(&inner).await?;
        if !res.status().is_success() {
            return Err(server_error(res).await);
        }
        let frame: SealedFrame = res.json().await.map_err(|e| http_err(&e))?;
        if frame.sid != ch.sid {
            return Err(Error::Crypto);
        }
        let pt = ch.s2c.open(frame.n, &frame.ct).map_err(|_| Error::Crypto)?;
        serde_json::from_slice(&pt).map_err(|_| Error::Crypto)
    }

    /// Stream a run's events (`GET /v1/runs/{id}/events`), resuming after `last_event_id`.
    pub async fn events(
        &self,
        run_id: &str,
        last_event_id: Option<&str>,
    ) -> Result<impl Stream<Item = Result<PlainEvent, Error>> + use<>, Error> {
        let mut headers = Vec::new();
        if let Some(id) = last_event_id {
            headers.push(("last-event-id".to_string(), id.to_string()));
        }
        let inner = InnerRequest {
            method: "GET".into(),
            path: format!("/v1/runs/{run_id}/events"),
            headers,
            body: String::new(),
        };
        let (ch, res) = self.send_retrying(&inner).await?;
        if !res.status().is_success() {
            return Err(server_error(res).await);
        }
        let is_stream = res
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("text/event-stream"));
        if !is_stream {
            // The inner request failed (for example 404); its sealed response says why.
            let frame: SealedFrame = res.json().await.map_err(|e| http_err(&e))?;
            let pt = ch.s2c.open(frame.n, &frame.ct).map_err(|_| Error::Crypto)?;
            let inner: InnerResponse = serde_json::from_slice(&pt).map_err(|_| Error::Crypto)?;
            let b: Option<ErrorBody> = serde_json::from_str(&inner.body).ok();
            return Err(Error::Server {
                status: inner.status,
                kind: b.as_ref().map(|b| b.error.kind.clone()).unwrap_or_default(),
                message: b.map(|b| b.error.message).unwrap_or_default(),
            });
        }
        let opener = ch.s2c.clone();
        let bytes = res.bytes_stream();
        Ok(sse_events(bytes).filter_map(move |data| {
            let opener = opener.clone();
            async move {
                let data = match data {
                    Ok(d) => d,
                    Err(e) => return Some(Err(e)),
                };
                let ev: SealedEvent = serde_json::from_str(&data).ok()?;
                Some(
                    opener
                        .open(ev.n, &ev.ct)
                        .map_err(|_| Error::Crypto)
                        .and_then(|pt| serde_json::from_slice(&pt).map_err(|_| Error::Crypto)),
                )
            }
        }))
    }
}

/// Outer SSE `data:` payloads (sealed events), skipping keep-alives.
fn sse_events<B: AsRef<[u8]>>(
    bytes: impl Stream<Item = reqwest::Result<B>> + Unpin + Send + 'static,
) -> impl Stream<Item = Result<String, Error>> {
    futures_util::stream::unfold(
        (bytes, String::new(), false),
        |(mut bytes, mut buf, done)| async move {
            if done {
                return None;
            }
            loop {
                if let Some(i) = buf.find("\n\n") {
                    let block: String = buf.drain(..i + 2).collect();
                    let data: Vec<&str> = block
                        .lines()
                        .filter_map(|l| l.strip_prefix("data:"))
                        .map(|d| d.strip_prefix(' ').unwrap_or(d))
                        .collect();
                    if data.is_empty() {
                        continue;
                    }
                    return Some((Ok(data.join("\n")), (bytes, buf, false)));
                }
                match bytes.next().await {
                    Some(Ok(chunk)) => {
                        buf.push_str(&String::from_utf8_lossy(chunk.as_ref()));
                        if buf.contains('\r') {
                            buf = buf.replace("\r\n", "\n");
                        }
                    }
                    Some(Err(e)) => return Some((Err(http_err(&e)), (bytes, buf, true))),
                    None => return None,
                }
            }
        },
    )
}

async fn handshake(http: &reqwest::Client, cfg: &Config) -> Result<Channel, Error> {
    let base = cfg.base_url.trim_end_matches('/');
    let mut nonce = [0u8; 32];
    voxagent_crypto::random_bytes(&mut nonce).map_err(|_| Error::Crypto)?;
    let res = http
        .post(format!("{base}/v2/session"))
        .json(&serde_json::json!({"nonce": B64.encode(nonce)}))
        .send()
        .await
        .map_err(|e| http_err(&e))?;
    if !res.status().is_success() {
        return Err(server_error(res).await);
    }
    let start: StartReply = res.json().await.map_err(|e| http_err(&e))?;
    let pk_bytes = B64
        .decode(&start.enclave_public_key)
        .map_err(|_| Error::Attestation("malformed enclave key".into()))?;
    let rd = session::report_data(&nonce, &pk_bytes, &start.build_id);
    verify_quote(&cfg.quote_policy, &start.quote, &start.measurement, &rd).await?;
    let pk = wrap::public_key(&pk_bytes).map_err(|_| Error::Attestation("bad key".into()))?;
    let info = session::session_info(&start.sid, &nonce, &rd);
    let open = SessionOpen {
        access_token: cfg.access_token.clone(),
        keys: cfg
            .keys
            .iter()
            .map(|(v, k)| ReleasedKey::new(*v, k))
            .collect(),
    };
    let (msg, keys) = session::client_open(&pk, &info, &open).map_err(|_| Error::Crypto)?;
    let res = http
        .post(format!("{base}/v2/session/{}/open", start.sid))
        .json(&serde_json::json!({"msg": B64.encode(msg)}))
        .send()
        .await
        .map_err(|e| http_err(&e))?;
    if !res.status().is_success() {
        return Err(server_error(res).await);
    }
    let frame: SealedFrame = res.json().await.map_err(|e| http_err(&e))?;
    let s2c = Opener::new(keys.s2c, Direction::ServerToClient, start.sid.clone());
    let pt = s2c.open(frame.n, &frame.ct).map_err(|_| Error::Crypto)?;
    let opened: Opened = serde_json::from_slice(&pt).map_err(|_| Error::Crypto)?;
    if opened.status != "open" || frame.sid != start.sid {
        return Err(Error::Crypto);
    }
    Ok(Channel {
        c2s: Sealer::new(keys.c2s, Direction::ClientToServer, start.sid.clone()),
        s2c: Arc::new(s2c),
        sid: start.sid,
        user_id: opened.user_id,
    })
}
