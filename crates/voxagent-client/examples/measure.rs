//! Print a running voxagent's TDX measurements as a `measurements.json` entry.
//!
//! ```text
//! cargo run -p voxagent-client --example measure -- https://agent.example.com "voxagent 0.9.0"
//! ```
//!
//! Intel's signature and the dstack event log are checked; the values are not compared with
//! any list. Compare them with the build (the service's attestation guide) before publishing them.

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let mut args = std::env::args().skip(1);
    let (Some(url), name) = (args.next(), args.next()) else {
        eprintln!("usage: measure <server url> [release name]");
        std::process::exit(2);
    };
    let name = name.unwrap_or_else(|| "unnamed".into());
    match voxagent_client::measure(&url, &name).await {
        Ok((entry, tcb)) => {
            eprintln!("TCB status: {tcb}");
            println!(
                "{}",
                serde_json::to_string_pretty(&entry).unwrap_or_default()
            );
        }
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    }
}
