# Provenance and Change List — `z_forks/hyper-fork`

- **Target binary:** Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Upstream basis:** `hyper` `0.14.16`.
- **Upstream license:** `MIT` (permissive).
- **This crate's authorship & license:** Independently authored clean-room Rust reconstruction under `MIT`, with zero external crates.io dependencies (`#![forbid(unsafe_code)]`).
- **Verified `#115` FDE coverage (`238/247` Location-FDEs matched, `406,983/503,606 B` relocation-qualified):**
  - `199/274` exact `file:line:col` matches against upstream `hyper 0.14.16`.
  - Complete differential emulation of both custom patch anchors (`36/36` live `#115` vectors + `9/9` single-byte `.text` mutation negative controls) in `research/work-items/RE-002-i3929-hyper-fork-patch-emulation`.
- **Formatting:** the 12 fork Locations of `body/body.rs`, `common/buf.rs`, `common/exec.rs`, `common/lazy.rs`, `error.rs`, `service/oneshot.rs` and `upgrade.rs` are those of the published files after rustfmt with `max_width=120, use_small_heuristics=Max, imports_granularity=Crate`; they are not source changes (`research/work-items/RE-002-i11388-hyper-unit-grouping`).
- **Change list vs upstream `hyper 0.14.16`:**
  1. `src/client/client.rs`: `+1` line delta (`url_to_socket_addr` connector plumbing).
  2. `src/client/connect/http.rs`: `+31` inserted lines (`+10@280`, `+11@364`, `+42@576..712`) adding `url_to_socket_addr: Option<BTreeMap<String, SocketAddr>>` to `HttpConfig`:
     - **Anchor #1 (`0x2e7c100..0x2e7d609`, `src/client/connect/http.rs:494:21`):** `ConnectingTcp::new` scans every `(pattern, addr)` entry in `config.url_to_socket_addr` with `dst_url.contains(pattern)`. If two or more patterns match `dst_url`, it panics with `"two matching urls {:?} {} {:?}"` (format template `0x44be0e`).
     - **Anchor #2 (`0x15aeae0..0x15af9cc`, `src/client/connect/http.rs:558:85`):** `ConnectingTcpRemote::connect` checks `self.override_addr`; when `Some(addr)`, it formats `"hyper-fork only trying {} on {}\n"` (template `0x44e4d0`) and replaces the DNS-resolved `SocketAddrs` slice with a single-element `[addr]` `Vec<SocketAddr>`. When `None`, DNS addresses pass through unchanged.
- **Honest open FDE accounting (9 of 247 Location-FDEs not yet byte-qualified in `zforks_audit.json`):**
  - `0x14ddb10` (17,202 B), `0x1723760` (2,226 B), `0x173be30` (5,484 B), `0x2a9a390` (1,600 B), `0x2b05410` (17,153 B), `0x2b0b1c0` (6,793 B), `0x2b0cc50` (18,818 B), `0x2b43290` (16,838 B), `0x2b73c20` (10,509 B).
