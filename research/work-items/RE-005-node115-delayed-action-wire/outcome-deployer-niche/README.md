# Outcome deployer native descriptor

## Evidence

Change types: non-ui

Proof of change: slot 88 at 0x60973c jumps to 0x2bcbfae. Both
that arm and 0x2bce92e advance past the tag and call writers
0x269fc10 and 0x269fa30. The zero-minus-qword overflow tests at
0x269fc21 and 0x269fa41 isolate exactly 1<<63. Infer an absent
string niche requiring only 16 bytes with tag. That branch emits
deactivate and nil even with poisoned trailing storage. Otherwise
0x269fd34 forwards a string descriptor (pointer and length at record
16 and 24). A zero length still produces activate. The outer map
always has two pairs. Only the venueName child follows container mode.
This fills the native input gap alongside the existing typed action.

Test results: 47 tests passed per profile. Across 32 settings and
seven inputs (absence and lengths 0/1/31/32/255/256), direct and
delayed matches rose from 0 to 448. All 2208 truncation, high tag,
pool bounds, pointer overflow and oversized length controls rejected.
Next resolve trailingStop retracement and optional activation price.

## Reproduce

RE-005 #3912 action-wire, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base 4d9b8924dbfe210eca1d7481e1fbba23c1b67fdb. Independent MIT Rust and existing lockfile.
After change

    a8557ff02b9175b0fe1d438c77a5f0392a31088badb5b1659da32ba4aaa01abb  src/node115-signed-action-four-field/src/string_record.rs
    5f02e78576ea7124bd2cf2c83d413a8745b78fd00935dfe1d1f774ebb0a10f7f  src/node115-signed-action-four-field/Cargo.lock

Run from repository root with Python, Capstone and rustc versions in offline.log

    python3 -B research/work-items/RE-005-node115-delayed-action-wire/outcome-deployer-niche/compare.py | diff - research/work-items/RE-005-node115-delayed-action-wire/outcome-deployer-niche/offline.log
    for opt in '' --release; do cargo test --offline --locked --manifest-path src/node115-signed-action-four-field/Cargo.toml $opt; done
    (cd research/work-items/RE-005-node115-delayed-action-wire/outcome-deployer-niche && sha256sum -c MANIFEST.sha256)

Runtime logs: tests.log strips checkout prefix. Run compare.py against base Rust
for before.log (writer summary and first assertion). The type-only-and-schedule
harness uses the static #115 model and account-vault-records probe built with
rustc --edition=2021 -O. offline.log retains ELF text VAs (file offset VA minus
4096), FDE bounds and hashes, raw instructions, four frozen records.tsv actions,
inner wire and SHA-256 per delayed result. Delayed calls at 0x27559fb and
0x2755d56 enter 0x2bce570 and 0x2bcbbf0. Both model outputs must agree before
comparison with Rust. Synthetic valid records only for target behavior.
Malformed rejections describe adapter policy. No captured execution, allocator
failure coverage, compiled comparisons, masks, relocation closure or gate claim.
