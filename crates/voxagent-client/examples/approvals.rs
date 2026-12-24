//! Draft and check signed approvals (approvals/README.md). Run from the repository's root.
//!
//! ```text
//! approvals approve <name> <compose hash>   draft a list that also trusts this build
//! approvals withdraw <compose hash>         draft a list that refuses this build
//! approvals renew                           draft the same list with a new end date
//! approvals check [days left] [old list]    check approvals/current.txt
//! ```
//!
//! Drafts go to `approvals/next.json`; `approvals/sign.sh <key>` signs one.

use voxagent_client::approvals::{ApprovedList, published_keys, read};
use voxagent_client::tdx::{TdxMeasurement, published};

const CURRENT: &str = "approvals/current.txt";
const NEXT: &str = "approvals/next.json";
const DAYS: i64 = 90;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let done = match args[..] {
        ["approve", name, hash] => draft(|l| approve(l, name, hash)),
        ["withdraw", hash] => draft(|l| {
            let hash = hash.to_ascii_lowercase();
            l.builds.retain(|b| !is(b, &hash));
            if !l.withdrawn.contains(&hash) {
                l.withdrawn.push(hash);
            }
            Ok(())
        }),
        ["renew"] => draft(|_| Ok(())),
        ["check"] => check(0, None),
        ["check", days] => days
            .parse()
            .map_err(|_| "days left must be a number".to_string())
            .and_then(|d| check(d, None)),
        ["check", days, old] => days
            .parse()
            .map_err(|_| "days left must be a number".to_string())
            .and_then(|d| check(d, Some(old))),
        _ => Err("usage: approvals approve <name> <compose hash> | withdraw <compose hash> | renew | check [days left] [old list]".into()),
    };
    if let Err(e) = done {
        eprintln!("{e}");
        std::process::exit(1);
    }
}

fn is(b: &TdxMeasurement, hash: &str) -> bool {
    b.compose_hash
        .as_deref()
        .is_some_and(|c| c.eq_ignore_ascii_case(hash))
}

fn approve(list: &mut ApprovedList, name: &str, hash: &str) -> Result<(), String> {
    let hash = hash.to_ascii_lowercase();
    if list.builds.iter().any(|b| is(b, &hash)) {
        return Err("that build is already approved; use renew for a new end date".into());
    }
    if list.withdrawn.contains(&hash) {
        return Err("that build was withdrawn".into());
    }
    // The machine image and size stay the same between updates: take them from the newest
    // entry. If they changed, edit approvals/next.json (`measure` prints them).
    let mut build = list
        .builds
        .last()
        .cloned()
        .or_else(|| published().pop())
        .ok_or("there is no entry to take the machine image from")?;
    build.name = name.into();
    build.compose_hash = Some(hash);
    list.builds.push(build);
    Ok(())
}

/// The published list, if there is one.
fn current(path: &str) -> Result<Option<ApprovedList>, String> {
    match std::fs::read_to_string(path) {
        Ok(text) if text.trim().is_empty() => Ok(None),
        Ok(text) => read(&text, &published_keys())
            .map(Some)
            .map_err(|e| format!("{path}: {e}")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{path}: {e}")),
    }
}

fn draft(change: impl FnOnce(&mut ApprovedList) -> Result<(), String>) -> Result<(), String> {
    let now = chrono::DateTime::from_timestamp(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs().cast_signed()),
        0,
    )
    .ok_or("the clock is wrong")?;
    let time = |t: chrono::DateTime<chrono::Utc>| t.format("%Y-%m-%dT%H:%M:%SZ").to_string();
    let mut list = current(CURRENT)?.unwrap_or_else(|| ApprovedList {
        version: 1,
        serial: 0,
        issued: String::new(),
        expires: String::new(),
        builds: published(),
        withdrawn: Vec::new(),
    });
    change(&mut list)?;
    list.serial += 1;
    list.issued = time(now);
    list.expires = time(now + chrono::TimeDelta::days(DAYS));
    list.validate()?;
    let text = serde_json::to_string_pretty(&list).map_err(|e| e.to_string())?;
    std::fs::write(NEXT, format!("{text}\n")).map_err(|e| format!("{NEXT}: {e}"))?;
    println!("{text}\n\nWritten to {NEXT}. Sign it with: approvals/sign.sh <your key>");
    Ok(())
}

fn check(days_left: i64, old: Option<&str>) -> Result<(), String> {
    let Some(list) = current(CURRENT)? else {
        println!("No approvals published yet.");
        return Ok(());
    };
    let (_, expires) = list.window()?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs().cast_signed());
    let left = (expires - now) / 86_400;
    println!("List {}, {left} days left. Approved:", list.serial);
    for b in &list.builds {
        println!("  {} {}", b.compose_hash.as_deref().unwrap_or("?"), b.name);
    }
    for w in &list.withdrawn {
        println!("  {w} WITHDRAWN");
    }
    if let Some(old) = old.map(current).transpose()?.flatten()
        && old != list
    {
        if list.serial <= old.serial {
            return Err(format!(
                "the serial must be above {}, or the apps ignore the list",
                old.serial
            ));
        }
        if let Some(w) = old.withdrawn.iter().find(|w| !list.withdrawn.contains(w)) {
            return Err(format!("{w} was withdrawn before and is missing now"));
        }
    }
    if left < days_left {
        return Err(format!(
            "The approvals run out on {}. Draft a new list with `renew`, sign it and push it, \
             or apps that rely on it stop connecting.",
            list.expires
        ));
    }
    Ok(())
}
