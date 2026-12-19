# RE-002 node #115: revm InvalidTransaction Display and Crypto default methods (vendored-crates-p20, issue #11389)

Three complete #115 `.eh_frame` FDEs compiled from source: rustc 1.95.0, thin-LTO release, overflow checks on,
`-C save-temps` (the post-LTO objects are compared). Harness: `harness/` (revm-precompile 36.0.3 without c-kzg,
revm-context-interface 19.0.3, tikv-jemallocator 0.6.0). `build.sh DIR` reproduces a build in about 2-4 minutes.

| node start | bytes | raw-equal | symbol |
|---|---|---|---|
| 0x5be0180 | 1427 | 1255 | `<revm_context_interface::result::InvalidTransaction as core::fmt::Display>::fmt` |
| 0x5be1c90 | 11 | 9 | `<&T as core::fmt::Display>::fmt` (core generic; T = ruint Uint, instantiated in revm-context-interface) |
| 0x5bed640 | 15 | 12 | `revm_precompile::interface::Crypto::secp256r1_verify_signature` (default method, tail call) |

Totals: 3 FDEs / 1,453 B / 1,276 raw-equal bytes; all bytes outside relocation fields are equal.

## Observations (offline.log)
- `census.py --write` accepts a compiled function for a node FDE only when it has the same length, equal bytes outside
  its relocation fields, and every relocation field lands on a node function whose own candidates hold the callee,
  on a registered window whose label names the callee, or on a registered window whose bytes equal the compiled
  callee outside its relocation fields; data fields must equal the node read-only data with pointers masked.
- The InvalidTransaction formatter dispatches through a 33-entry jump table. Each entry of the node table selects
  the same function offset as the compiled table (`jump_targets` in census.json); with the table moved by 8 bytes
  the check fails.
- 51 linked fields; for each, a referent shifted by 16 bytes (functions) or 8 bytes (data, jump table) is rejected.
- Two builds in different directories agree.
- 0x5be1c90 calls 0x5be2eb0, registered as ruint `Debug for Uint` (node115-w4-thinlto-vendored-crates-5be2eb0).
  ruint `Debug` only calls `Display::fmt`, so the two bodies are identical; the link is accepted because the
  node bytes at 0x5be2eb0 equal the compiled `Display` body outside its relocation fields.

## Not claimed
- 0x5be3e60 (`<&u128 as Display>::fmt`, 83 B) is also reproduced by this build, but it is already registered from a
  compiled probe (node115-revm-blob-price-5be3e60); it is only a link target here.
- Crate versions are chosen because the strings, jump table and call graph agree; this packet does not prove that
  #115 used these exact releases rather than releases with identical code for these functions.

## Reproduce

    bash research/work-items/RE-002-node115-vendored-p20-revm-crypto-display/build.sh $TMPDIR/rv1
    bash research/work-items/RE-002-node115-vendored-p20-revm-crypto-display/build.sh $TMPDIR/rv2
    python3 research/work-items/RE-002-node115-vendored-p20-revm-crypto-display/census.py --write $TMPDIR/rv1/target/release/deps $TMPDIR/rv2/target/release/deps
    python3 tools/run_tests.py --only tests/test_vendored_p20_revm_115.py

revm is MIT licensed (REVM-LICENSE-MIT).
