# voxagent-client

Client-side cryptography and transport for the hosted VoxCtrl agent service: what VoxCtrl
(and other clients) need to talk to it end to end. Nothing here handles more than one
user; the service itself is not in this repository.

| Crate | What |
|---|---|
| `voxagent-crypto` | Content encryption (XChaCha20-Poly1305, per-table HKDF subkeys), DEK wrapping to device and recovery keys (HPKE, X-Wing: ML-KEM-768 + X25519), the session handshake, sealed request/response/event framing, and the test vectors |
| `voxagent-client` | Async client: checks the server's attestation quote, releases the DEK over HPKE, sends sealed `/v1/*` requests and reads sealed event streams, and reconnects after `session_unknown` |

## How a session works

1. `POST /v2/session {nonce}` returns a session id, the enclave's X-Wing public key, its build
   id and a quote whose report data starts with `SHA-256(nonce | key | build_id)`.
2. The client verifies the quote, then HPKE-seals `{access_token, keys}` to the enclave key
   and posts it to `POST /v2/session/{sid}/open`. Both sides derive one key per direction
   from the HPKE exporter; the server answers with a sealed `{status: "open"}`.
3. `POST /v2/sealed {sid, n, ct}` carries any `/v1/*` request; event streams come back as
   SSE frames whose data is `{n, ct}`. Each counter is accepted once.

Exact byte formats are in the crate docs (`content`, `wrap`, `session`, `sealed` modules).

Production servers send Intel TDX quotes. `QuotePolicy::Tdx` checks the quote's signature
chain to Intel's root with `dcap-qvl` (collateral fetched from Intel PCS or a PCCS you name),
refuses out-of-date TCB levels by default, checks the report data, and accepts only the
builds compiled in (`crates/voxagent-client/measurements.json`) and, with
`TdxPolicy::approvals`, those in the signed public list [`approvals/current.txt`](approvals/README.md).
On dstack (Phala Cloud) an entry can also name a `compose_hash`: the client replays the event
log the server sends to the quote's RTMR3 and matches the compose hash dstack logged.
`cargo run -p voxagent-client --example measure -- <url> <name>` prints a running server's
entry. `tests/data/dstack_quote_report.json` is dstack's CC0 sample quote.
`QuotePolicy::DevelopmentTestQuote` is for development servers only and proves nothing.

New devices (`voxagent_crypto::devices`): the first device shows a recovery code (128 bits,
26 characters); the `recovery` copy of the data key is wrapped to a key pair derived from it.
A new device shows a 12-character pairing code made from its public key; a device that holds
the key compares it before wrapping the key to the new device, so a swapped key is caught.

## Test vectors

`crates/voxagent-crypto/vectors/v1.json` pins every format. Any other implementation (the
Kotlin client in VoxCtrl Keys, for example) must open the content, wrap and session vectors
and reproduce the content and sealed-frame ciphertexts. Regenerate after a deliberate format
change with:

```
cargo run -p voxagent-crypto --example vectors > crates/voxagent-crypto/vectors/v1.json
```

## Use from VoxCtrl

Pin a commit (or a release tag once one exists):

```toml
voxagent-client = { git = "https://github.com/JRufer/voxagent-client", rev = "<commit>" }
```

## Development

```
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

MIT licensed.
