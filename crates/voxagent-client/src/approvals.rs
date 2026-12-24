//! Signed approvals: server builds trusted without an app release.
//!
//! The list compiled into the client ([`crate::tdx::published`]) names the builds known when
//! it was released. Newer builds are approved in one public file, `approvals/current.txt` in
//! the `voxagent-client` repository: a JSON list followed by an SSH signature
//! (`ssh-keygen -Y sign`) over its exact text. The keys that may sign it are compiled in
//! (`approval_keys.txt`), so neither GitHub nor the server can add a build.
//!
//! - **Fetched from GitHub, never from the server**, so everyone is offered the same list and
//!   every approval is public. Nothing about the user or the server is sent.
//! - **It expires**, at most [`MAX_DAYS`] after it was issued. After that it approves nothing.
//! - **It can withdraw a build**, by compose hash, also one compiled in. A withdrawal holds
//!   after the list expires.
//! - **It never goes back**: each list has a higher serial than the one before, the newest
//!   seen is kept on disk, and an older one is ignored.
//! - Without an answer from GitHub, the builds compiled in and the kept list still work.
//!
//! An approved build still has to pass every other check in [`crate::tdx`].

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};

use crate::tdx::TdxMeasurement;

/// Where the current list is published.
pub const URL: &str =
    "https://raw.githubusercontent.com/JRufer/voxagent-client/main/approvals/current.txt";
/// The signature namespace (`ssh-keygen -Y sign -n`): a signature the same key made for
/// anything else is not an approval.
pub const NAMESPACE: &str = "voxagent-approvals";
/// The longest a list may be good for, from `issued` to `expires`.
pub const MAX_DAYS: i64 = 120;

const DAY: i64 = 86_400;
const MAX_BYTES: usize = 64 * 1024;
const TIMEOUT: Duration = Duration::from_secs(5);
/// A list fetched less than this ago is not fetched again, unless a build is unknown.
const FRESH: Duration = Duration::from_secs(12 * 3600);
/// After a try, how long until the next routine one, and until one for an unknown build.
const RETRY: Duration = Duration::from_secs(3600);
const RETRY_UNKNOWN: Duration = Duration::from_secs(30);

const SIG_BEGIN: &str = "-----BEGIN SSH SIGNATURE-----";
const SIG_END: &str = "-----END SSH SIGNATURE-----";

/// The signed text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovedList {
    /// Format version: 1.
    pub version: u32,
    /// Higher in every new list.
    pub serial: u32,
    /// When it was made (RFC 3339).
    pub issued: String,
    /// When it stops approving builds (RFC 3339).
    pub expires: String,
    /// The approved builds. Each must name its compose hash.
    pub builds: Vec<TdxMeasurement>,
    /// Compose hashes to refuse, even when compiled in.
    #[serde(default)]
    pub withdrawn: Vec<String>,
}

impl ApprovedList {
    /// `issued` and `expires` in Unix seconds.
    ///
    /// # Errors
    /// One of them is not a time.
    pub fn window(&self) -> Result<(i64, i64), String> {
        let secs = |s: &str| {
            time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339)
                .map(time::OffsetDateTime::unix_timestamp)
                .map_err(|_| format!("`{s}` is not a time"))
        };
        Ok((secs(&self.issued)?, secs(&self.expires)?))
    }

    /// Whether the list is well formed (signatures aside).
    ///
    /// # Errors
    /// What is wrong with it, in words.
    pub fn validate(&self) -> Result<(), String> {
        let is_hex = |s: &str, n: usize| s.len() == n && s.bytes().all(|b| b.is_ascii_hexdigit());
        if self.version != 1 {
            return Err(format!("unknown list version {}", self.version));
        }
        let (issued, expires) = self.window()?;
        if expires <= issued || expires - issued > MAX_DAYS * DAY {
            return Err(format!("it must expire within {MAX_DAYS} days"));
        }
        for b in &self.builds {
            let registers = [&b.mrtd, &b.rtmr0, &b.rtmr1, &b.rtmr2];
            // Without a compose hash an entry would approve any app on that machine image.
            if !registers.iter().all(|r| is_hex(r, 96))
                || !b.rtmr3.as_deref().is_none_or(|r| is_hex(r, 96))
                || !b.compose_hash.as_deref().is_some_and(|c| is_hex(c, 64))
            {
                return Err(format!("the entry `{}` is incomplete", b.name));
            }
        }
        if !self.withdrawn.iter().all(|c| is_hex(c, 64)) {
            return Err("a withdrawn compose hash is malformed".into());
        }
        Ok(())
    }
}

/// The public keys that may sign approvals (`approval_keys.txt`), as OpenSSH writes them.
#[must_use]
pub fn published_keys() -> Vec<String> {
    include_str!("../approval_keys.txt")
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(String::from)
        .collect()
}

/// Read a published list: checks its signature against `keys`, then its form. Does not look
/// at the clock.
///
/// # Errors
/// Why it cannot be trusted, in words.
pub fn read(text: &str, keys: &[String]) -> Result<ApprovedList, String> {
    let at = text
        .find(&format!("\n{SIG_BEGIN}\n"))
        .ok_or("the list has no signature")?;
    let (message, signature) = text.split_at(at + 1);
    verify(message.as_bytes(), signature, keys)?;
    let list: ApprovedList =
        serde_json::from_str(message).map_err(|_| "the list could not be read".to_string())?;
    list.validate()?;
    Ok(list)
}

/// Check an armored SSH signature (OpenSSH's PROTOCOL.sshsig) by one of `keys` over
/// `message`. Ed25519 keys, plain or on a security key (then with a touch).
fn verify(message: &[u8], armored: &str, keys: &[String]) -> Result<(), String> {
    let bad = || "the list's signature could not be read".to_string();
    let body: String = armored
        .trim()
        .strip_prefix(SIG_BEGIN)
        .and_then(|s| s.strip_suffix(SIG_END))
        .ok_or_else(bad)?
        .split_ascii_whitespace()
        .collect();
    let blob = B64.decode(body).map_err(|_| bad())?;
    let mut r = Wire(blob.strip_prefix(b"SSHSIG").ok_or_else(bad)?);
    if r.take(4).ok_or_else(bad)? != 1u32.to_be_bytes() {
        return Err(bad());
    }
    let mut next = || r.string().ok_or_else(bad);
    let (key, namespace, reserved, hash, signature) = (next()?, next()?, next()?, next()?, next()?);
    if !r.0.is_empty() {
        return Err(bad());
    }
    if namespace != NAMESPACE.as_bytes() || hash != b"sha512" {
        return Err("the list's signature is for something else".into());
    }
    let known = keys.iter().any(|line| {
        line.split_ascii_whitespace()
            .nth(1)
            .and_then(|b| B64.decode(b).ok())
            .is_some_and(|k| k == key)
    });
    if !known {
        return Err("the list is signed by a key this app does not know".into());
    }

    let mut signed = b"SSHSIG".to_vec();
    for part in [namespace, reserved, hash, &Sha512::digest(message)[..]] {
        signed.extend(u32::try_from(part.len()).map_err(|_| bad())?.to_be_bytes());
        signed.extend(part);
    }
    let (mut k, mut s) = (Wire(key), Wire(signature));
    let kind = k.string().ok_or_else(bad)?;
    let public = k.string().ok_or_else(bad)?;
    if s.string() != Some(kind) {
        return Err(bad());
    }
    let sig = s.string().ok_or_else(bad)?;
    match kind {
        b"ssh-ed25519" => {}
        // PROTOCOL.u2f: the security key signs hashes, its flags and its counter.
        b"sk-ssh-ed25519@openssh.com" => {
            let application = k.string().ok_or_else(bad)?;
            let flags_counter = s.take(5).ok_or_else(bad)?;
            if flags_counter[0] & 1 == 0 {
                return Err("the list was signed without touching the security key".into());
            }
            let mut outer = Sha256::digest(application).to_vec();
            outer.extend(flags_counter);
            outer.extend(Sha256::digest(&signed));
            signed = outer;
        }
        _ => return Err("the list is signed with an unsupported kind of key".into()),
    }
    if !k.0.is_empty() || !s.0.is_empty() {
        return Err(bad());
    }
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, public)
        .verify(&signed, sig)
        .map_err(|_| "the list's signature does not match its text".to_string())
}

/// SSH's wire format, read from the front.
struct Wire<'a>(&'a [u8]);

impl<'a> Wire<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(head)
    }

    fn string(&mut self) -> Option<&'a [u8]> {
        let n = u32::from_be_bytes(self.take(4)?.try_into().ok()?);
        self.take(usize::try_from(n).ok()?)
    }
}

/// The published approvals, as one client keeps them.
#[derive(Debug, Clone)]
pub struct Approvals {
    /// Public keys that may sign (OpenSSH lines). With none, nothing is fetched or approved.
    pub keys: Vec<String>,
    /// Where the list is.
    pub url: String,
    /// The file the newest list is kept in. Its folder must exist.
    pub cache: PathBuf,
}

/// When each cache file was last refreshed or tried.
static TRIED: Mutex<Option<HashMap<PathBuf, Instant>>> = Mutex::new(None);

impl Approvals {
    /// The published list ([`URL`]) signed by the published keys, kept in `cache`.
    #[must_use]
    pub fn published(cache: PathBuf) -> Self {
        Self {
            keys: published_keys(),
            url: URL.into(),
            cache,
        }
    }

    /// The newest list seen, if its signature still checks out.
    #[must_use]
    pub fn kept(&self) -> Option<ApprovedList> {
        read(&std::fs::read_to_string(&self.cache).ok()?, &self.keys).ok()
    }

    /// The builds to trust at `now` (Unix seconds): `built_in` and the kept list's while it
    /// is good, without the withdrawn ones.
    #[must_use]
    pub fn apply(&self, built_in: &[TdxMeasurement], now: i64) -> Vec<TdxMeasurement> {
        let mut builds = built_in.to_vec();
        if let Some(list) = self.kept() {
            if list.window().is_ok_and(|(_, expires)| now < expires) {
                builds.extend(list.builds);
            }
            builds.retain(|b| {
                b.compose_hash
                    .as_deref()
                    .is_none_or(|c| !list.withdrawn.iter().any(|w| w.eq_ignore_ascii_case(c)))
            });
        }
        builds
    }

    /// Fetch the list when it is time to: twice a day, or with `unknown` (the server runs a
    /// build that is not on any list) at once. True when a newer list was kept. A failure
    /// changes nothing.
    pub async fn refresh(&self, unknown: bool) -> bool {
        if self.keys.is_empty() || !self.due(unknown) {
            return false;
        }
        match self.fetch().await {
            Some(text) => self.keep(&text, unix_now()),
            None => false,
        }
    }

    /// Whether to fetch now; counts as a try when it says yes.
    fn due(&self, unknown: bool) -> bool {
        let fetched = std::fs::metadata(&self.cache)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| SystemTime::now().duration_since(t).ok());
        if !unknown && fetched.is_some_and(|age| age < FRESH) {
            return false;
        }
        let mut tried = TRIED.lock().unwrap_or_else(PoisonError::into_inner);
        let tried = tried.get_or_insert_with(HashMap::new);
        let wait = if unknown { RETRY_UNKNOWN } else { RETRY };
        if tried.get(&self.cache).is_some_and(|t| t.elapsed() < wait) {
            return false;
        }
        tried.insert(self.cache.clone(), Instant::now());
        true
    }

    async fn fetch(&self) -> Option<String> {
        let http = reqwest::Client::builder().timeout(TIMEOUT).build().ok()?;
        let mut res = http.get(&self.url).send().await.ok()?;
        if !res.status().is_success() {
            return None;
        }
        let mut body = Vec::new();
        while let Some(chunk) = res.chunk().await.ok()? {
            body.extend_from_slice(&chunk);
            if body.len() > MAX_BYTES {
                return None;
            }
        }
        String::from_utf8(body).ok()
    }

    /// Keep `text` when it is signed and newer than the kept list; true when it was. The
    /// same list again only marks the kept one as fresh.
    fn keep(&self, text: &str, now: i64) -> bool {
        let Ok(list) = read(text, &self.keys) else {
            return false;
        };
        if list.window().map_or(true, |(issued, _)| issued > now + DAY) {
            return false;
        }
        let kept = self.kept();
        let newer = kept.as_ref().is_none_or(|k| list.serial > k.serial);
        if !newer && kept.as_ref() != Some(&list) {
            return false;
        }
        write(&self.cache, text).is_ok() && newer
    }
}

/// Replace `path` in one step.
fn write(path: &Path, text: &str) -> std::io::Result<()> {
    let part = path.with_extension(format!("part{}", std::process::id()));
    std::fs::write(&part, text)?;
    std::fs::rename(&part, path)
}

pub(crate) fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    // Signed with throwaway keys; see tests/data/README.md.
    const LIST: &str = include_str!("../tests/data/approvals/list.txt"); // serial 2
    const NEWER: &str = include_str!("../tests/data/approvals/security-key.txt"); // serial 3
    /// 2026-12-15 and 2027-06-01: while the test lists are good, and after.
    const DURING: i64 = 1_797_292_800;
    const AFTER: i64 = 1_811_808_000;

    fn keys() -> Vec<String> {
        include_str!("../tests/data/approvals/keys.txt")
            .lines()
            .map(String::from)
            .collect()
    }

    fn approvals(test: &str, url: String) -> Approvals {
        let dir =
            std::env::temp_dir().join(format!("voxagent-approvals-{}-{test}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("{e}"));
        Approvals {
            keys: keys(),
            url,
            cache: dir.join("approvals.txt"),
        }
    }

    fn build(c: &str) -> TdxMeasurement {
        TdxMeasurement {
            name: c.into(),
            mrtd: "a".repeat(96),
            rtmr0: "b".repeat(96),
            rtmr1: "c".repeat(96),
            rtmr2: "d".repeat(96),
            rtmr3: None,
            compose_hash: Some(c.repeat(64)),
        }
    }

    fn names(builds: &[TdxMeasurement]) -> Vec<&str> {
        builds.iter().map(|b| b.name.as_str()).collect()
    }

    #[test]
    fn lists_signed_by_a_known_key_are_read() {
        let list = read(LIST, &keys()).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!((list.serial, names(&list.builds)), (2, vec!["two"]));
        let list = read(NEWER, &keys()).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            (list.serial, names(&list.builds)),
            (3, vec!["two", "three"])
        );
    }

    #[test]
    fn anything_else_is_refused() {
        let refused = |text: &str, why: &str| {
            let err = read(text, &keys()).unwrap_err();
            assert!(err.contains(why), "{err} (wanted: {why})");
        };
        refused(&LIST.replace("\"serial\": 2", "\"serial\": 9"), "match");
        refused(&LIST.replace("\n{", "\n {").replacen('{', " {", 1), "match");
        refused("{}", "no signature");
        refused(&LIST[..LIST.len() - 40], "could not be read");
        refused(
            include_str!("../tests/data/approvals/stranger-list.txt"),
            "does not know",
        );
        refused(
            include_str!("../tests/data/approvals/other-namespace.txt"),
            "something else",
        );
        refused(
            include_str!("../tests/data/approvals/untouched.txt"),
            "without touching",
        );
        refused(
            include_str!("../tests/data/approvals/too-long.txt"),
            "within 120 days",
        );
        refused(
            include_str!("../tests/data/approvals/no-compose-hash.txt"),
            "incomplete",
        );
        assert!(read(LIST, &[]).unwrap_err().contains("does not know"));
        // One list's signature on another's text.
        let (text, _) = LIST.split_once(SIG_BEGIN).unwrap_or_default();
        let (_, sig) = NEWER.split_once(SIG_BEGIN).unwrap_or_default();
        refused(&format!("{text}{SIG_BEGIN}{sig}"), "match");
    }

    #[test]
    fn a_list_approves_until_it_expires_and_withdraws_for_good() {
        let a = approvals("apply", String::new());
        let built_in = [build("0"), build("1")];
        // Nothing kept yet: what is compiled in.
        assert_eq!(names(&a.apply(&built_in, DURING)), ["0", "1"]);
        assert!(a.keep(LIST, DURING));
        assert_eq!(names(&a.apply(&built_in, DURING)), ["0", "two"]);
        assert_eq!(names(&a.apply(&built_in, AFTER)), ["0"]);
        // A key removed from the app takes its list with it.
        let other = Approvals {
            keys: Vec::new(),
            ..a
        };
        assert_eq!(names(&other.apply(&built_in, DURING)), ["0", "1"]);
    }

    #[test]
    fn an_older_list_never_replaces_a_newer_one() {
        let a = approvals("serial", String::new());
        assert!(a.keep(NEWER, DURING));
        assert!(!a.keep(NEWER, DURING), "the same list is not news");
        assert!(!a.keep(LIST, DURING));
        assert!(!a.keep("garbage", DURING));
        assert_eq!(a.kept().map(|l| l.serial), Some(3));
        // Issued in the future: not kept.
        let b = approvals("future", String::new());
        assert!(!b.keep(LIST, DURING - 60 * DAY));
        assert!(b.kept().is_none());
    }

    #[tokio::test]
    async fn the_list_is_fetched_when_due() {
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("{e}"));
        let at = server.local_addr().unwrap_or_else(|e| panic!("{e}"));
        let answered = std::thread::spawn(move || {
            let (mut s, _) = server.accept().unwrap_or_else(|e| panic!("{e}"));
            let mut buf = [0u8; 2048];
            let n = s.read(&mut buf).unwrap_or(0);
            let _ = write!(
                s,
                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{LIST}",
                LIST.len()
            );
            String::from_utf8_lossy(&buf[..n]).into_owned()
        });
        let a = approvals("fetch", format!("http://{at}/approvals/current.txt"));
        // The clock check would refuse a list from the future on a machine set before it.
        let ok = a.refresh(false).await;
        let asked = answered.join().unwrap_or_default();
        assert!(asked.starts_with("GET /approvals/current.txt "), "{asked}");
        assert!(!asked.to_ascii_lowercase().contains("authorization"));
        assert!(ok && a.kept().is_some());
        // Fresh now, and just tried: no more requests (the server is gone).
        assert!(!a.due(false) && !a.due(true));

        // Without keys nothing is asked.
        let none = Approvals {
            keys: Vec::new(),
            ..approvals("nokeys", "http://127.0.0.1:1/".into())
        };
        assert!(!none.refresh(true).await);
        assert!(none.due(true), "it was not counted as a try");
    }

    #[test]
    fn the_published_files_are_well_formed() {
        for line in published_keys() {
            let kind = line.split(' ').next().unwrap_or_default().to_string();
            assert!(
                ["ssh-ed25519", "sk-ssh-ed25519@openssh.com"].contains(&kind.as_str()),
                "{line}"
            );
            let blob = line.split(' ').nth(1).and_then(|b| B64.decode(b).ok());
            assert!(blob.is_some_and(|b| b.len() > 50), "{line}");
        }
    }
}
