# RE-001 #3906 · TLS host selection through the #115 connector future

Worker new24-foundation-256, foundation, Linux x86-64. Tested base
`00efe93c37332eb1bddaae5e4ee298a6e3a2415a` plus this packet and
`src/hyper-tls-fork/src/client.rs`. Target SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The packet commit identifies the tested change. Independent edits are MIT.

## Question and change

The base client passed the unstripped userinfo through to the TLS plan.
The integration base bf6394f913f3a6657be15c0de2e40ab92ecaa480 already
separates the URI host from userinfo, port and IPv6 brackets in
hyper-fork. Reuse that parser and keep the original URL for address
selection. Two regression tests cover an exact URL override with @ in
the path and the IPv6 branch with and without userinfo. The historical
control builds the old client with all four original hyper-fork source
files. The initial worker ran a separate normalization inside the TLS
connector. Its output is retained in worker.log. The integrated version
uses the existing parser for this operation and compiles the bracket
expression only in the independent comparison. No live TLS session ran.

## Observations

All addresses are ELF VAs in hex. The seed list is empty. The catalogue
already assigns the three lead polls and their callers to foundation.
RE-002-tls-override-call established the caller layout. RE-002-node115-dep-forks-hyper-tls-fork-proof
bound future tables, and RE-001-i11388-r6w27-hyper-tls-poll-layout studied
poll differences. Here the new comparison follows the *host value* across
that interface and tests real local routes against rebuilt authority logic.

* The call at 2cebba3 enters 294f1a0. The https equality edge at 294f22c
  reaches 294f1d3. For nonempty authority, 294f1e4 calls via 64e12a8,
  whose ELF RELATIVE addend selects 2e4e6f0. The archived override object's
  GOTPCREL field +46 names authority::host. Its PLT32 field +103 reaches
  trim_matches at 25fa6e0 via 294f2a2. RAX/RDX travel through RDI/RSI.
  The 882-byte caller has 113 differing bytes, all inside 31 four-byte
  relocation fields. Both archive inputs and both bodies are hash checked.
* The rebuilt http 0.2.12 host helper matches 440/512 raw and all 440 fixed
  bytes. It calls SplitInternal::next_back with @ (40) at 2e4e748, checks
  for [ (5b), and searches for ] (5d) or colon (3a). The reverse split
  matches 477/497 raw and all fixed bytes. The reconstructed bracket
  expression in a public wrapper matches 339/339 raw. A preliminary
  array pattern instead compiled to 403 bytes. Source and target hashes,
  fresh object hex, actual ELF relocation tuples and recomputed differences
  are in offline.log. Only four-byte PC32, PLT32 and GOTPCREL fields
  with addend -4 are excluded. No linked operands are inserted.
* For nonempty output the memcpy at 294f2e5 uses the trimmed slice.
  Stores at 294f402/407/40c put length, allocation pointer and length at
  rsp+58/60/68. The flag is at rsp+90. The 128 hex byte copy from rsp+58
  and table 6440d68 lead to poll 294f520 via table+18. State zero reaches
  294f54e. After HTTP polling, the zero flag branch at 294f7bb bypasses
  the loads from object+8/+10. The other path moves these words to
  +68/+70. This supports interpreting them as the TLS host slice.
  The verifier checks indexed .eh_frame records directly, local immediate
  branch boundaries and selected reachable paths with returning calls.
  It resolves the initial state entry only, excluding exception edges.

## Limits

This tests accepted local URIs. Missing-host behavior remains local
policy (the native empty-authority branch supplies an empty slice).
The planner's HTTP override test protects existing delegation. It does
not establish every native override rule. Public http version identity
is ambiguous. The local next_match helper is 518 vs 754 bytes despite
both call destinations agreeing with the registered search helper.
Other panic/data relocations, downstream handshake and full poll identity
remain open. No additional registerable windows, gates or coverage credit.

## Evidence

Change types: non-ui

Test results: make doctor and make verify passed on the base. Doctor
reports exact rebuild unavailable. Replay requires the base Git object,
work/index/node-115-fde.tsv, Capstone, pyelftools, rustc +1.95.0 and the
cached http-0.2.12.crate pinned by RE-002-tls-override-call/probe.lock
(MIT OR Apache-2.0). The verifier extracts only its host function into
scratch, compiles with -O -C overflow-checks=yes, and links the differential
check to the actual Cargo test build. Two Cargo jobs, offline and locked.

Proof of change: both new tests fail on the base client with the same
test module. Six pass on this change and nine authorities agree with the
rebuilt helpers, including ports 0 and 65535. Changing one bit in a copy
of the GOT relocation addend fails binding despite unchanged caller bytes.

Runtime logs: offline.log is deterministic stdout. Only locally built Rust
ran. Replay from the repository root with Bash.

```bash
set -eo pipefail
P=research/work-items/RE-001-node115-new24-foundation-256-proof
python3 "$P/verify.py" | cmp - "$P/offline.log"
(cd "$P" && sha256sum -c MANIFEST.sha256)
CARGO_TARGET_DIR="$PWD/work/cargo256" CARGO_BUILD_JOBS=2 cargo +1.95.0 test --offline --locked --manifest-path src/hyper-tls-fork/Cargo.toml
```
