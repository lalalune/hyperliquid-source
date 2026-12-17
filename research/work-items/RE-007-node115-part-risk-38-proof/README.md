# RE-007 #3916 · risk-38 · comparison dispatch

Linux AMD64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Release test revision 73554a0fc5dfef8d45202e6e06b6f009c626c443. Static offline analysis only.

## Observations

The earlier RE-007-node115-margin-comparison packet reported 876 bytes
for the 873-byte parent. The original assigned recon binary emitted 938
bytes and two chain calls. The new Cargo example emits four direct Map
fold calls without an extra closure argument. From the join at 0x38b576e
through the return at 0x38b5968, 491/507 raw bytes agree, and all 491
bytes outside the four E8 rel32 operands agree. This contiguous suffix
includes both iterator-state copies, retirement, restart and all returns.
The verifier checks the actual .eh_frame headers using indexed addresses,
decodes caller FDEs containing 0x3f17e53 and 0x4477dae, and checks both
direct edges into 0x38b5600.

For the entire 0x38b5600..0x38b5969 FDE the build is **869/873 bytes
in length**. In the tree paths #115 sets dl at 0x38b563b then copies
it to r12b at 0x38b5644, and sets al at 0x38b575e then copies it to bl
at 0x38b5767. Each conditional jump goes to the copy, skipping only
a length load. The build sets r12b and bl directly. The graph check
contracts these two copies, renames those SETNE outputs, compares branch
destinations by instruction index and compares all remaining mnemonics
and operands except direct fold addresses. All 21 jumps agree under this
mapping. This structural check is separate from the suffix byte count.

Call sites 0x38b5831, 0x38b58fe, 0x38b5920 and 0x38b594a point to
0x37c1b60, 0x37c0890, 0x37c0bf0 and 0x37c0de0 respectively. The verifier
checks operand order and unsigned JA/JB break versus JBE/JAE continue
branches, and one range call per fold. The original two partition helpers
still match 454/454 raw bytes. Each has two calls from the range.
Flipping the built immediate corresponding to 0x38b5908 changes crossing
from 2 to 3. Flipping the first call displacement changes its destination.
Both are rejected even though call displacements are excluded from byte scoring.

## Interpretation and limits

The example imports main.rs and clones the two iterator states before each
pass. No higher left limit returns 0. A higher limit triggers a fresh scan
for a lower one, giving 2 on crossing and 1 otherwise. The test checks
six cases in all four wrapped deque/tree combinations against explicit
expectations and model::compare. It covers 127/128 and adjacent final u64
keys. Row names and units remain inferred. The example uses the locked
crate's jemallocator and std collections. Indexmap and Rayon remain
manifest dependencies outside this path. The existing adversarial test
checks recon's deterministic output.

The new folds are 781 bytes each versus 481, and range is 500 versus
450 at 0x3cd80d0. Predicate checks do not prove helper identity. No
whole-FDE registration candidate, gate change, or runtime equivalence.
The coordinator can review the 507-byte suffix separately. An early
direct edit failed the older packet's main.rs hash test. Restoring the
original file and using an example preserved that proof. The focused
manifest, committed-body and record checks then passed. Existing
rayon-core and tikv-jemallocator dependency warnings remain.

## Evidence

Change types: non-ui

Test results: Linux x86-64, rustc 1.95.0, two release tests passed.
Run from repository root with the existing FDE index and locked sources.

```sh
export CARGO_TARGET_DIR=$PWD/work/r38 CARGO_BUILD_JOBS=2
p=research/work-items/RE-007-node115-part-risk-38-proof
make doctor
make verify
cargo +1.95.0 test --manifest-path src/node115-risk-margin-table/Cargo.toml --release -j2 --offline --locked --all-targets
python3 -m unittest tests.test_risk_margin_table_115.MarginTable115Test.test_manifest_matches_files tests.test_risk_margin_table_115.MarginTable115Test.test_committed_body_compares_with_target tests.test_risk_margin_table_115.MarginTable115Test.test_records_bind_target_and_window
python3 "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: [Verifier](verify.py) rebuilds the release example and checks
the dispatch, both corruptions, fold predicates and partition bodies.

Runtime logs: [Offline comparison](offline.log) and [release tests](tests.log).
