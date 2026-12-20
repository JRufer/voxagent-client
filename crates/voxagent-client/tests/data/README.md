`tdx_quote` and `tdx_quote_collateral.json` are the sample Intel TDX quote and its
collateral from [dcap-qvl](https://github.com/Phala-Network/dcap-qvl) 0.7.1
(`sample/`, MIT License, Copyright (c) 2026 Phala Network). They let the TDX checks in
`src/tdx.rs` run against a real, Intel-signed quote without a network.

`dstack_quote_report.json` is a dstack `GetQuote` reply (quote and event log) from
[dstack](https://github.com/Dstack-TEE/dstack) (`dstack/verifier/fixtures/quote-report.json`,
CC0-1.0). It checks the event-log replay and compose hash in `src/tdx.rs`.
