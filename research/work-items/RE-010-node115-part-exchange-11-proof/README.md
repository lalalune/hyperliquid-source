# RE-010 #3919 exchange 11 | Account balance tree lookup

Linux AMD64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested on base `73554a0fc5dfef8d45202e6e06b6f009c626c443` with source hashes in rust.log.
The prior RE-001-node115-outcome-account-settlement-projection packet leaves
map search open. The dependency-free no_std lib.rs accepted precomputed
results only. It now shares gates and arithmetic with a fallible lazy reader.
The new tree.rs supplies that reader for one representation. No Cargo changes.

## Observations

offline.log records the direct call at 0x391473f and the two inlined searches.
The verifier reads the two indexed FDEs from .eh_frame, checks CIE encoding
and ranges, decodes both bodies completely and checks direct jump boundaries.
The seed list is empty. No registered byte window overlapped the projection
in the inspected catalogue. These loops are inside 0x38da9e0..0x38daf71,
with no independent FDE or compiler identity claim.

* The first descriptor word is compared against (2^63 + 1) minus one.
  Equality selects the tree. A zero root at +8 leads to zero balances.
  +16 supplies a descent counter saved at rsp+0x38. The first search uses
  copies in rax and rcx. The second starts again with rbp and the saved counter.
* At 0x38dab40 and 0x38dacb5 the unsigned word at +0x16a supplies n.
  Both loops stop when 24*n plus a running negative displacement becomes
  zero. The key index starts at -1, so +0x10 plus eight times that index
  reads key i at +8+8*i. CMP, SETA and SBB give 1 for unsigned greater,
  0 for equal and 255 for less. Greater advances. The first exit tests
  zero, the second excludes 255 after ruling out 1.
* On equality the displacement has already decreased by 24. Subtracting it
  and adding 0x48 gives +0x60+24*i. Two qwords there feed the previously
  established total and held gates. Less selects child i, exhaustion child n.
  Subtracting one from zero branches on borrow to the miss path. Otherwise
  +0x170+8*i supplies the next node and the loop restarts.

## Inference and limits

Sorted unsigned keys, tree height and opaque child identifiers describe the
observed reads. Eleven keys fit before +0x60. Rejecting larger counts,
truncation and unresolved nodes is offline reader policy. Assume well-formed
acyclic trees and valid heights. The probe uses synthetic routing fixtures,
including empty children, without assuming native occupancy invariants.
The alternate branch calls 0x45584b0 at 0x38daba7 and 0x38dad1d and remains
open. Allocation, diagnostics that do not return, parallel scheduling and
ledger application remain outside scope. No target execution, emulation,
byte normalization, registerable match or gate credit.

## Evidence

Change types: non-ui

Test results: 14 Rust tests including 3 new tests, release build and rustfmt
passed. Clippy unavailable on +1.95.0 as recorded in rust.log. Initial
make doctor and make verify passed. Full suite deferred to integration.

Proof of change: verify.py extracts matching count, key, value, stride, held
and child parameters from the two loops and builds an independent Rust probe
against the real library. It checks all 11 hit slots and 12 insertion positions
at both leaf and internal height, including keys across the sign bit. After
the digest guard, changing the first CMP displacement in memory shifts the
fixture key array by eight bytes and breaks the Rust comparison. Separate
unit tests exercise truncated edges, oversized counts, lookup suppression
and a two-child payout. This compares layout and selected semantics only.

Runtime logs: offline.log and rust.log. Replay from repository root with
Python 3, pyelftools, Capstone 5.0.7 and Rust 1.95.0.

```sh
p=research/work-items/RE-010-node115-part-exchange-11-proof
s=src/node115-outcome-account-projection
export CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR="$PWD/work/ex11-target"
mkdir -p work
make doctor
make verify
python3 "$p/verify.py" > work/ex11run
cmp work/ex11run "$p/offline.log"
cargo +1.95.0 test --offline --locked --manifest-path "$s/Cargo.toml"
cargo +1.95.0 build --offline --locked --release --target x86_64-unknown-linux-gnu --manifest-path "$s/Cargo.toml"
rustfmt +1.95.0 --edition 2024 --check "$s/lib.rs" "$p/probe.rs"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Unavailable check was `cargo +1.95.0 clippy --offline --locked --all-targets --manifest-path src/node115-outcome-account-projection/Cargo.toml -- -D warnings`.
