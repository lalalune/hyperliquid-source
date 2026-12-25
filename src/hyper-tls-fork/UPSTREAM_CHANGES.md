# Provenance and Change List — `z_forks/hyper-tls-fork`

- **Target binary:** Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Upstream basis:** `hyper-tls` `0.5.0`.
- **Upstream license:** `MIT OR Apache-2.0` (permissive).
- **This crate's authorship & license:** Independently authored clean-room Rust reconstruction under `MIT OR Apache-2.0`, depending only on the workspace crate `hyper-fork` (zero external crates.io dependencies, `#![forbid(unsafe_code)]`).
- **Verified `#115` FDE coverage (`6/6` Location-FDEs matched, `7,276/7,276 B`, 6 relocation-qualified):**
  - `src/client.rs:127:19` and `src/client.rs:142:30` (constant `-8` lines vs upstream `hyper-tls 0.5.0` lines `135` & `150`), including `0x15d09e0..0x15d14eb`, `0x16d82c0..0x16d8ad1`, and `0x294f520..0x294fdc8`.
  - Exact error string `"https required but URI was not https"` verified at `#115` `0x6247ac`.
- **Change list vs upstream `hyper-tls 0.5.0`:**
  1. Re-points the `hyper` dependency to the private `hyper-fork` crate so TLS connections inherit `HttpConnector::set_url_to_socket_addr` overrides.
  2. Removes 8 lines above `HttpsConnector::call` in `src/client.rs`, shifting both `Location` anchors by `-8` lines (`135 -> 127`, `150 -> 142`).
  3. Preserves `https_only(bool)`, ASCII case-insensitive `"https"` scheme enforcement, and `Error::HttpsOnly` formatting (`"https required but URI was not https"`).
