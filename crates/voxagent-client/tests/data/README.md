`tdx_quote` and `tdx_quote_collateral.json` are the sample Intel TDX quote and its
collateral from [dcap-qvl](https://github.com/Phala-Network/dcap-qvl) 0.7.1
(`sample/`, MIT License, Copyright (c) 2026 Phala Network). They let the TDX checks in
`src/tdx.rs` run against a real, Intel-signed quote without a network.

`dstack_quote_report.json` is a dstack `GetQuote` reply (quote and event log) from
[dstack](https://github.com/Dstack-TEE/dstack) (`dstack/verifier/fixtures/quote-report.json`,
CC0-1.0). It checks the event-log replay and compose hash in `src/tdx.rs`.

`approvals/`: lists signed with throwaway keys whose private halves were not kept (`keys.txt`
has the public ones). All but two were signed by OpenSSH's `ssh-keygen -Y sign`.
`security-key.txt` and `untouched.txt` carry a security key's signature made in software
(OpenSSH's PROTOCOL.u2f); `ssh-keygen -Y verify` accepts both, and `untouched.txt` has the
touch flag off, which we refuse. VoxCtrl Keys tests against the same files.
