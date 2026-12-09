//! Print the test vectors (see `voxagent_crypto::vectors`).
fn main() {
    println!(
        "{}",
        serde_json::to_string_pretty(&voxagent_crypto::vectors::generate()).unwrap_or_default()
    );
}
