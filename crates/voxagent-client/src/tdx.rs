//! Checking an Intel TDX quote from a voxagent server.
//!
//! A quote is trusted when all of these hold:
//!
//! 1. Intel's signature chain verifies to Intel's root, with collateral (certificates,
//!    revocation lists, TCB info) fetched from Intel's PCS or a PCCS ([`dcap_qvl`]).
//! 2. The platform's TCB status is one the policy accepts (by default only `UpToDate`).
//! 3. The TD is not a debug TD (`dcap_qvl` refuses those).
//! 4. Its measurements (MRTD and RTMR0-2, and RTMR3 when the entry names it) match one of
//!    the published images: the list compiled into the client ([`published`]) or a signed
//!    approval ([`crate::approvals`]), never one the server hands out.
//! 5. On dstack, when the entry names a compose hash: the event log the server sends
//!    replays to the quote's RTMR3, and its `compose-hash` event (logged before
//!    `system-ready`, so by dstack itself and not by the app) is the published one. The
//!    compose file pins every image by digest, so this names the exact code running.
//! 6. Its report data is this session's: `SHA-256(nonce || enclave key || build id)`, so
//!    the enclave key the client releases its keys to was made inside that TD.

use serde::{Deserialize, Serialize};

use crate::approvals::{Approvals, unix_now};

/// Intel's Provisioning Certification Service.
pub const INTEL_PCS: &str = "https://api.trustedservices.intel.com";
/// The revocation list of Intel's SGX/TDX root CA (its CRL distribution point).
const INTEL_ROOT_CRL: &str = "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der";

/// One published image: hex of its measurement registers (96 hex characters each).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TdxMeasurement {
    /// What it is, for messages (for example `voxagent 0.9.0`).
    pub name: String,
    /// MRTD: the TD's initial memory (firmware).
    pub mrtd: String,
    /// RTMR0: firmware configuration.
    pub rtmr0: String,
    /// RTMR1: the kernel.
    pub rtmr1: String,
    /// RTMR2: the kernel command line and initrd.
    pub rtmr2: String,
    /// RTMR3: the application (on dstack, the compose file and its keys). Absent = any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtmr3: Option<String>,
    /// On dstack: SHA-256 of the app's compose file (64 hex characters), checked through
    /// the event log. Absent = any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compose_hash: Option<String>,
}

#[derive(Deserialize)]
struct Published {
    tdx: Vec<TdxMeasurement>,
}

/// The measurements published with this client (`measurements.json`).
#[must_use]
pub fn published() -> Vec<TdxMeasurement> {
    serde_json::from_str::<Published>(include_str!("../measurements.json"))
        .map(|p| p.tdx)
        .unwrap_or_default()
}

/// How to judge a TDX quote.
#[derive(Debug, Clone)]
pub struct TdxPolicy {
    /// Images to trust. Empty trusts none.
    pub measurements: Vec<TdxMeasurement>,
    /// Signed approvals to trust beside them; they can also withdraw one. None = only
    /// `measurements`.
    pub approvals: Option<Approvals>,
    /// Where collateral comes from ([`INTEL_PCS`] or a PCCS).
    pub collateral_url: String,
    /// TCB statuses to accept (`UpToDate`, `SWHardeningNeeded`, ...).
    pub accepted_tcb: Vec<String>,
}

impl Default for TdxPolicy {
    /// The published images, Intel's PCS, and only an up-to-date platform.
    fn default() -> Self {
        Self {
            measurements: published(),
            approvals: None,
            collateral_url: INTEL_PCS.into(),
            accepted_tcb: vec!["UpToDate".into()],
        }
    }
}

/// Check `raw` (a TDX quote) against `policy` and this session's `report_data`: fetches
/// collateral, and the signed approvals when it is time to, then [`check_with_collateral`].
/// A quote that fails is checked again when that brings a newer list.
///
/// # Errors
/// Why the quote is not trusted, in words.
pub async fn check(
    policy: &TdxPolicy,
    raw: &[u8],
    event_log: Option<&str>,
    report_data: &[u8; 32],
) -> Result<(), String> {
    let refresh = async |unknown: bool| match &policy.approvals {
        Some(a) => a.refresh(unknown).await,
        None => false,
    };
    let (collateral, _) = futures_util::join!(
        fetch_collateral(&policy.collateral_url, raw),
        refresh(false)
    );
    let collateral = collateral
        .map_err(|e| format!("could not fetch Intel's collateral for the quote ({e})"))?;
    let judge = || {
        let now = u64::try_from(unix_now()).unwrap_or(0);
        check_with_collateral(policy, raw, &collateral, now, event_log, report_data)
    };
    match judge() {
        Err(_) if refresh(true).await => judge(),
        result => result,
    }
}

/// The collateral for a TDX quote whose PCK chain is in the quote (certification data type
/// 5, what TDX guests produce): CRLs, TCB info and QE identity from `base` (Intel's PCS, or
/// a PCCS speaking the same v4 API).
///
/// # Errors
/// What could not be read or fetched, in words.
pub async fn fetch_collateral(
    base: &str,
    raw: &[u8],
) -> Result<dcap_qvl::QuoteCollateralV3, String> {
    use scale::Decode;
    let quote = dcap_qvl::quote::Quote::decode(&mut &raw[..])
        .map_err(|_| "unreadable quote".to_string())?;
    let fmspc: String = dcap_qvl::intel::quote_fmspc(&quote)
        .map_err(|e| format!("no FMSPC in the quote: {e}"))?
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect();
    let ca = dcap_qvl::intel::quote_ca(&quote)
        .map_err(|e| format!("no PCK CA in the quote: {e}"))?
        .as_id_str();
    let base = base.trim_end_matches('/');
    let http = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .map_err(|_| "no HTTP client".to_string())?;
    let get = |url: String| {
        let http = http.clone();
        async move {
            let res = http
                .get(&url)
                .send()
                .await
                .map_err(|_| format!("{url}: no answer"))?;
            if !res.status().is_success() {
                return Err(format!("{url}: HTTP {}", res.status().as_u16()));
            }
            let headers = res.headers().clone();
            let body = res.bytes().await.map_err(|_| format!("{url}: cut off"))?;
            Ok::<_, String>((headers, body.to_vec()))
        }
    };
    let header = |h: &reqwest::header::HeaderMap, names: &[&str]| {
        names
            .iter()
            .find_map(|n| h.get(*n).and_then(|v| v.to_str().ok()))
            .map(percent_decode)
            .ok_or_else(|| format!("missing {}", names[0]))
    };

    let (h, pck_crl) = get(format!(
        "{base}/sgx/certification/v4/pckcrl?ca={ca}&encoding=der"
    ))
    .await?;
    let pck_crl_issuer_chain = header(&h, &["SGX-PCK-CRL-Issuer-Chain"])?;
    let (h, tcb) = get(format!(
        "{base}/tdx/certification/v4/tcb?fmspc={fmspc}&update=standard"
    ))
    .await?;
    let tcb_info_issuer_chain =
        header(&h, &["TCB-Info-Issuer-Chain", "SGX-TCB-Info-Issuer-Chain"])?;
    let (h, qe) = get(format!(
        "{base}/tdx/certification/v4/qe/identity?update=standard"
    ))
    .await?;
    let qe_identity_issuer_chain = header(&h, &["SGX-Enclave-Identity-Issuer-Chain"])?;
    let root_ca_crl = if base.starts_with(INTEL_PCS) {
        get(INTEL_ROOT_CRL.to_string()).await?.1
    } else {
        // A PCCS serves the root CA's CRL itself, hex-encoded.
        let (_, hex) = get(format!("{base}/sgx/certification/v4/rootcacrl")).await?;
        from_hex(std::str::from_utf8(&hex).unwrap_or_default())
            .ok_or_else(|| "unreadable root CA CRL".to_string())?
    };

    // Intel signs the exact text of `tcbInfo` and `enclaveIdentity`: keep it as served.
    #[derive(serde::Deserialize)]
    struct Signed<'a> {
        #[serde(rename = "tcbInfo", alias = "enclaveIdentity", borrow)]
        body: &'a serde_json::value::RawValue,
        signature: String,
    }
    let tcb: Signed<'_> =
        serde_json::from_slice(&tcb).map_err(|_| "unreadable TCB info".to_string())?;
    let qe: Signed<'_> =
        serde_json::from_slice(&qe).map_err(|_| "unreadable QE identity".to_string())?;
    Ok(dcap_qvl::QuoteCollateralV3 {
        pck_crl_issuer_chain,
        root_ca_crl,
        pck_crl,
        tcb_info_issuer_chain,
        tcb_info: tcb.body.get().to_string(),
        tcb_info_signature: from_hex(&tcb.signature).ok_or("bad TCB info signature")?,
        qe_identity_issuer_chain,
        qe_identity: qe.body.get().to_string(),
        qe_identity_signature: from_hex(&qe.signature).ok_or("bad QE identity signature")?,
        // TDX quotes carry their PCK chain; verify() takes it from there.
        pck_certificate_chain: None,
    })
}

fn from_hex(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

/// `%XX` escapes decoded (the PCS URL-encodes its PEM chains in headers).
fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && let Some(v) = s
                .get(i + 1..i + 3)
                .and_then(|h| u8::from_str_radix(h, 16).ok())
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// What a running server's quote says, for publishing it: an entry for
/// `measurements.json` (named `name`), after Intel's signature and the event log check out.
/// It trusts no list, so it says nothing about whether the server should be trusted; a
/// person compares the values with the build before publishing them.
///
/// # Errors
/// Why the quote could not be read or checked, in words.
pub async fn measure_quote(
    raw: &[u8],
    event_log: Option<&str>,
    report_data: &[u8; 32],
    name: &str,
) -> Result<(TdxMeasurement, String), String> {
    let collateral = fetch_collateral(INTEL_PCS, raw)
        .await
        .map_err(|e| format!("could not fetch Intel's collateral for the quote ({e})"))?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let verified = dcap_qvl::verify::verify(raw, &collateral, now)
        .map_err(|e| format!("Intel's signature on the quote did not verify ({e})"))?;
    let td = verified
        .report
        .as_td10()
        .ok_or_else(|| "not a TDX quote".to_string())?;
    let mut want = [0u8; 64];
    want[..32].copy_from_slice(report_data);
    if td.report_data != want {
        return Err("the quote does not bind this session".into());
    }
    let compose_hash = match event_log {
        Some(log) => replay_rtmr3(log, &td.rt_mr3)?,
        None => None,
    };
    Ok((
        TdxMeasurement {
            name: name.into(),
            mrtd: hex(&td.mr_td),
            rtmr0: hex(&td.rt_mr0),
            rtmr1: hex(&td.rt_mr1),
            rtmr2: hex(&td.rt_mr2),
            rtmr3: None,
            compose_hash,
        },
        verified.status,
    ))
}

/// [`check`] with collateral already in hand, at `now` (Unix seconds).
///
/// # Errors
/// Why the quote is not trusted, in words.
pub fn check_with_collateral(
    policy: &TdxPolicy,
    raw: &[u8],
    collateral: &dcap_qvl::QuoteCollateralV3,
    now: u64,
    event_log: Option<&str>,
    report_data: &[u8; 32],
) -> Result<(), String> {
    let verified = dcap_qvl::verify::verify(raw, collateral, now)
        .map_err(|e| format!("Intel's signature on the quote did not verify ({e})"))?;
    if !policy.accepted_tcb.contains(&verified.status) {
        return Err(format!(
            "the server's platform is not up to date (TCB status {})",
            verified.status
        ));
    }
    let td = verified
        .report
        .as_td10()
        .ok_or_else(|| "not a TDX quote".to_string())?;
    match &policy.approvals {
        Some(a) => {
            let now = i64::try_from(now).unwrap_or(i64::MAX);
            let trusted = a.apply(&policy.measurements, now);
            check_report(&trusted, td, event_log, report_data)
        }
        None => check_report(&policy.measurements, td, event_log, report_data),
    }
}

/// Steps 4 to 6 on a verified report.
fn check_report(
    trusted: &[TdxMeasurement],
    td: &dcap_qvl::quote::TDReport10,
    event_log: Option<&str>,
    report_data: &[u8; 32],
) -> Result<(), String> {
    let same = |want: &str, got: &[u8]| want.trim().eq_ignore_ascii_case(&hex(got));
    let images: Vec<&TdxMeasurement> = trusted
        .iter()
        .filter(|m| {
            same(&m.mrtd, &td.mr_td)
                && same(&m.rtmr0, &td.rt_mr0)
                && same(&m.rtmr1, &td.rt_mr1)
                && same(&m.rtmr2, &td.rt_mr2)
                && m.rtmr3.as_deref().is_none_or(|r| same(r, &td.rt_mr3))
        })
        .collect();
    if images.is_empty() {
        return Err(format!(
            "it runs an image that is not on the published list (MRTD {}…)",
            &hex(&td.mr_td)[..16]
        ));
    }
    let compose = match event_log {
        Some(log) => replay_rtmr3(log, &td.rt_mr3)?,
        None => None,
    };
    let app_known = images.iter().any(|m| {
        m.compose_hash.as_deref().is_none_or(|want| {
            compose
                .as_deref()
                .is_some_and(|got| got.eq_ignore_ascii_case(want.trim()))
        })
    });
    if !app_known {
        return Err(match compose {
            Some(c) => format!(
                "it runs an app that is not on the published list (compose hash {}…)",
                &c[..c.len().min(16)]
            ),
            None => "it did not prove which app it runs (no dstack event log)".into(),
        });
    }
    let mut want = [0u8; 64];
    want[..32].copy_from_slice(report_data);
    if td.report_data != want {
        return Err("the quote does not bind this session".into());
    }
    Ok(())
}

/// dstack's runtime event type: the events extended into RTMR3.
const DSTACK_RUNTIME_EVENT: u32 = 0x0800_0001;

/// One entry of dstack's event log (`GetQuote`'s `event_log`, a JSON array).
#[derive(Deserialize)]
struct Event {
    imr: u32,
    event_type: u32,
    #[serde(default)]
    event: String,
    /// Hex.
    #[serde(default)]
    event_payload: String,
    /// 2 = the digest is over canonical JSON; absent or 1 = the binary form.
    #[serde(default)]
    version: Option<u32>,
}

/// Replay the runtime events of a dstack event log and check they give `rtmr3`. Each
/// event's digest is recomputed from its name and payload, never taken from the log.
/// Returns the compose hash (hex) that dstack logged before `system-ready`, if any.
///
/// # Errors
/// Why the log does not match the quote, in words.
pub fn replay_rtmr3(event_log: &str, rtmr3: &[u8]) -> Result<Option<String>, String> {
    use sha2::{Digest, Sha384};
    let events: Vec<Event> = serde_json::from_str(event_log)
        .map_err(|_| "the server's event log could not be read".to_string())?;
    let mut mr = [0u8; 48];
    let mut compose = None;
    let mut ready = false;
    for e in events
        .iter()
        .filter(|e| e.event_type == DSTACK_RUNTIME_EVENT)
    {
        if e.imr != 3 {
            return Err("the server's event log has a runtime event outside RTMR3".into());
        }
        let payload = from_hex(&e.event_payload)
            .ok_or_else(|| "the server's event log has a malformed payload".to_string())?;
        let digest = match e.version.unwrap_or(1) {
            1 => {
                if e.event.contains(':') {
                    return Err("the server's event log has an ambiguous event name".into());
                }
                let mut h = Sha384::new();
                h.update(DSTACK_RUNTIME_EVENT.to_le_bytes());
                h.update(b":");
                h.update(e.event.as_bytes());
                h.update(b":");
                h.update(&payload);
                h.finalize()
            }
            2 => Sha384::digest(canonical_v2(&e.event, &payload)?.as_bytes()),
            v => return Err(format!("the server's event log has unknown version {v}")),
        };
        let mut h = Sha384::new();
        h.update(mr);
        h.update(digest);
        mr.copy_from_slice(&h.finalize());
        if !ready {
            match e.event.as_str() {
                "compose-hash" if compose.is_none() => compose = Some(hex(&payload)),
                "system-ready" => ready = true,
                _ => {}
            }
        }
    }
    if mr[..] != *rtmr3 {
        return Err("the server's event log does not match its quote (RTMR3)".into());
    }
    Ok(compose)
}

/// The V2 digest input: RFC 8785 canonical JSON (keys sorted, JSON string escaping).
fn canonical_v2(name: &str, payload: &[u8]) -> Result<String, String> {
    let name = serde_json::to_string(name).map_err(|x| x.to_string())?;
    Ok(format!(
        "{{\"name\":{name},\"payload\":\"{}\",\"type\":{DSTACK_RUNTIME_EVENT}}}",
        hex(payload)
    ))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const QUOTE: &[u8] = include_bytes!("../tests/data/tdx_quote");

    fn collateral() -> (dcap_qvl::QuoteCollateralV3, u64) {
        let c: dcap_qvl::QuoteCollateralV3 =
            serde_json::from_slice(include_bytes!("../tests/data/tdx_quote_collateral.json"))
                .unwrap_or_else(|e| panic!("{e}"));
        // Just after the newest of the TCB info and QE identity was issued: inside every
        // piece's validity, as dcap-qvl's own tests choose.
        let issued = |json: &str| {
            let v: serde_json::Value = serde_json::from_str(json).unwrap_or_else(|e| panic!("{e}"));
            time_of(v["issueDate"].as_str().unwrap_or_default())
        };
        let now = issued(&c.tcb_info).max(issued(&c.qe_identity)) + 60;
        (c, now)
    }

    /// Seconds since 1970 of an RFC 3339 UTC time (`2025-01-01T00:00:00Z`).
    fn time_of(s: &str) -> u64 {
        let n = |a: usize, b: usize| s[a..b].parse::<i64>().unwrap_or_else(|e| panic!("{e}"));
        let (y, m, d) = (n(0, 4), n(5, 7), n(8, 10));
        let (y, m) = if m <= 2 { (y - 1, m + 9) } else { (y, m - 3) };
        let era = y.div_euclid(400);
        let yoe = y - era * 400;
        let doy = (153 * m + 2) / 5 + d - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        let days = era * 146_097 + doe - 719_468;
        u64::try_from(days * 86_400 + n(11, 13) * 3600 + n(14, 16) * 60 + n(17, 19))
            .unwrap_or_default()
    }

    /// The sample quote's own measurements and report data.
    fn sample() -> (TdxMeasurement, [u8; 64]) {
        let (c, now) = collateral();
        let v = dcap_qvl::verify::verify(QUOTE, &c, now).unwrap_or_else(|e| panic!("{e}"));
        let td = *v.report.as_td10().unwrap_or_else(|| panic!("not TDX"));
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        (
            TdxMeasurement {
                name: "sample".into(),
                mrtd: hex(&td.mr_td),
                rtmr0: hex(&td.rt_mr0),
                rtmr1: hex(&td.rt_mr1),
                rtmr2: hex(&td.rt_mr2),
                rtmr3: None,
                compose_hash: None,
            },
            td.report_data,
        )
    }

    fn policy(m: Vec<TdxMeasurement>) -> TdxPolicy {
        TdxPolicy {
            measurements: m,
            approvals: None,
            collateral_url: INTEL_PCS.into(),
            // The sample platform is not up to date; its status is tested separately.
            accepted_tcb: vec![
                "UpToDate".into(),
                "SWHardeningNeeded".into(),
                "ConfigurationAndSWHardeningNeeded".into(),
                "OutOfDate".into(),
                "OutOfDateConfigurationNeeded".into(),
                "ConfigurationNeeded".into(),
            ],
        }
    }

    #[test]
    fn a_real_quote_is_checked_against_the_list_and_the_session() {
        let (c, now) = collateral();
        let (m, rd) = sample();
        // The sample's report data stands in for this session's.
        let mut session = [0u8; 32];
        session.copy_from_slice(&rd[..32]);
        if rd[32..].iter().any(|b| *b != 0) {
            // Our servers put the hash in the first half and zeros after; the sample may not.
            let mut p = policy(vec![m.clone()]);
            p.measurements[0].rtmr3 = None;
            let err = check_with_collateral(&p, QUOTE, &c, now, None, &session).unwrap_err();
            assert!(err.contains("does not bind"), "{err}");
        } else {
            check_with_collateral(&policy(vec![m.clone()]), QUOTE, &c, now, None, &session)
                .unwrap_or_else(|e| panic!("{e}"));
        }
        // Another session's data: refused.
        let err = check_with_collateral(&policy(vec![m.clone()]), QUOTE, &c, now, None, &[7u8; 32])
            .unwrap_err();
        assert!(err.contains("does not bind"), "{err}");
        // An image not on the list: refused, whatever the session.
        let mut other = m.clone();
        other.rtmr1 = "00".repeat(48);
        let err = check_with_collateral(&policy(vec![other]), QUOTE, &c, now, None, &session)
            .unwrap_err();
        assert!(err.contains("not on the published list"), "{err}");
        let err =
            check_with_collateral(&policy(Vec::new()), QUOTE, &c, now, None, &session).unwrap_err();
        assert!(err.contains("not on the published list"), "{err}");
        // RTMR3, when named, must match too.
        let mut pinned = m;
        pinned.rtmr3 = Some("11".repeat(48));
        let err = check_with_collateral(&policy(vec![pinned]), QUOTE, &c, now, None, &session)
            .unwrap_err();
        assert!(err.contains("not on the published list"), "{err}");
    }

    #[test]
    fn a_kept_approval_list_is_applied_to_the_quote() {
        let (c, now) = collateral();
        let (m, _) = sample();
        let cache = std::env::temp_dir().join(format!("voxagent-tdx-{}", std::process::id()));
        std::fs::write(&cache, include_str!("../tests/data/approvals/list.txt"))
            .unwrap_or_else(|e| panic!("{e}"));
        let judge = |compose: &str| {
            let mut m = m.clone();
            m.compose_hash = Some(compose.repeat(64));
            let mut p = policy(vec![m]);
            p.approvals = Some(Approvals {
                keys: include_str!("../tests/data/approvals/keys.txt")
                    .lines()
                    .map(String::from)
                    .collect(),
                url: String::new(),
                cache: cache.clone(),
            });
            check_with_collateral(&p, QUOTE, &c, now, None, &[0u8; 32]).unwrap_err()
        };
        // The image is known, so the check goes on to its app; the same entry withdrawn by
        // the list is as good as absent.
        assert!(judge("5").contains("did not prove which app"));
        assert!(judge("1").contains("not on the published list"));
        let _ = std::fs::remove_file(&cache);
    }

    #[test]
    fn a_platform_that_is_not_up_to_date_is_refused_by_default() {
        let (c, now) = collateral();
        let (m, _) = sample();
        let v = dcap_qvl::verify::verify(QUOTE, &c, now).unwrap_or_else(|e| panic!("{e}"));
        let strict = TdxPolicy {
            measurements: vec![m],
            ..TdxPolicy::default()
        };
        let got = check_with_collateral(&strict, QUOTE, &c, now, None, &[0u8; 32]);
        if v.status == "UpToDate" {
            assert!(got.is_ok() || got.is_err_and(|e| e.contains("does not bind")));
        } else {
            let err = got.unwrap_err();
            assert!(err.contains("not up to date"), "{err}");
        }
    }

    #[test]
    fn a_tampered_quote_does_not_verify() {
        let (c, now) = collateral();
        let (m, _) = sample();
        let mut bad = QUOTE.to_vec();
        // A byte of the report data (header 48 + body offset 520).
        bad[48 + 520] ^= 1;
        let err =
            check_with_collateral(&policy(vec![m]), &bad, &c, now, None, &[0u8; 32]).unwrap_err();
        assert!(err.contains("did not verify"), "{err}");
    }

    #[test]
    fn helpers_decode_what_the_pcs_sends() {
        assert_eq!(percent_decode("-----BEGIN%20CERT%0A"), "-----BEGIN CERT\n");
        assert_eq!(percent_decode("100%"), "100%");
        assert_eq!(from_hex("00ffA0"), Some(vec![0, 255, 160]));
        assert_eq!(from_hex("abc"), None);
        // The fields of the sample quote that collateral is fetched by.
        use scale::Decode;
        let q = dcap_qvl::quote::Quote::decode(&mut &QUOTE[..]).unwrap_or_else(|e| panic!("{e}"));
        assert!(dcap_qvl::intel::quote_fmspc(&q).is_ok());
        assert!(dcap_qvl::intel::quote_ca(&q).is_ok());
    }

    #[test]
    fn the_published_list_parses() {
        assert!(serde_json::from_str::<Published>(include_str!("../measurements.json")).is_ok());
    }

    /// dstack's sample `GetQuote` reply: (event log, RTMR3 from the quote).
    fn dstack_sample() -> (String, Vec<u8>) {
        let v: serde_json::Value =
            serde_json::from_slice(include_bytes!("../tests/data/dstack_quote_report.json"))
                .unwrap_or_else(|e| panic!("{e}"));
        let quote = from_hex(v["quote"].as_str().unwrap_or_default())
            .unwrap_or_else(|| panic!("quote hex"));
        // TD quote v4: 48-byte header, then the TD report; RTMR3 is at 472 in it.
        let rtmr3 = quote[48 + 472..48 + 520].to_vec();
        (
            v["event_log"].as_str().unwrap_or_default().to_string(),
            rtmr3,
        )
    }

    #[test]
    fn dstack_event_log_replays_to_rtmr3_and_names_the_compose_hash() {
        let (log, rtmr3) = dstack_sample();
        assert_eq!(
            replay_rtmr3(&log, &rtmr3)
                .unwrap_or_else(|e| panic!("{e}"))
                .as_deref(),
            Some("3763bc34552cf3a27ff71ad5f7a90471562a1a2df552dfc1998cba2d60da27e7")
        );

        // A different compose hash (or any changed event) no longer gives RTMR3.
        let forged = log.replace(
            "3763bc34552cf3a27ff71ad5f7a90471562a1a2df552dfc1998cba2d60da27e7",
            "0000bc34552cf3a27ff71ad5f7a90471562a1a2df552dfc1998cba2d60da27e7",
        );
        assert_ne!(forged, log);
        let err = replay_rtmr3(&forged, &rtmr3).unwrap_err();
        assert!(err.contains("RTMR3"), "{err}");

        // Dropping an event is caught too.
        let mut events: Vec<serde_json::Value> =
            serde_json::from_str(&log).unwrap_or_else(|e| panic!("{e}"));
        let last = events
            .iter()
            .rposition(|e| e["event_type"] == DSTACK_RUNTIME_EVENT)
            .unwrap_or_else(|| panic!("no runtime event"));
        events.remove(last);
        let shorter = serde_json::to_string(&events).unwrap_or_else(|e| panic!("{e}"));
        assert!(replay_rtmr3(&shorter, &rtmr3).is_err());

        assert!(replay_rtmr3("not json", &rtmr3).is_err());
    }

    #[test]
    fn v2_events_hash_dstacks_canonical_json() {
        // The exact strings from dstack's own tests (cc-eventlog runtime_events.rs).
        assert_eq!(
            canonical_v2("compose-hash", &[0xab, 0xcd]).unwrap_or_default(),
            r#"{"name":"compose-hash","payload":"abcd","type":134217729}"#
        );
        assert_eq!(
            canonical_v2("event\"with\\special\nchars", &[0xff]).unwrap_or_default(),
            r#"{"name":"event\"with\\special\nchars","payload":"ff","type":134217729}"#
        );
    }

    #[test]
    fn a_compose_hash_entry_needs_the_matching_event_log() {
        let (c, now) = collateral();
        let (mut m, rd) = sample();
        let mut session = [0u8; 32];
        session.copy_from_slice(&rd[..32]);
        m.compose_hash =
            Some("3763bc34552cf3a27ff71ad5f7a90471562a1a2df552dfc1998cba2d60da27e7".into());
        let err =
            check_with_collateral(&policy(vec![m]), QUOTE, &c, now, None, &session).unwrap_err();
        assert!(err.contains("did not prove which app"), "{err}");
    }
}
