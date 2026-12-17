# Native trailing stop wire

## Evidence

Change types: non-ui

Proof of change: slot 89 at 0x609740 leads to 0x2bce4f2, advancing
eight bytes before calling 0x2915ec0. Its borrowed counterpart
0x2bd0e72 calls 0x2916310. Body-relative reads at 0x2915f97,
0x2915fb0 and 0x2916098 put the unsigned asset at +80 and flags
at +84/+85. Size pointer and length come from +40/+48 at
0x291607e. The dword comparison at 0x2916104 selects a two-byte px
or three-byte pct key for the descriptor at +8 via 0x227a520.
Infer valid selectors 1 and 0 respectively. The model retains
the single-pair map in positional mode too. At 0x291618e body+56
feeds 0x293d1a0. The overflow test at 0x293d204 selects nil only
for 1<<63, leaving the seventh field present. These loads require
94 readable bytes from the original tag. The new adapter supplies
native records to the same direct and delayed paths as other tags.

Test results: 48 tests passed per profile. Across 32 envelope
settings, two retracements, three price states and four flag pairs
with varying size lengths and u32 asset widths, direct and delayed
matches rose from 0 to 1536. All 13056 negative checks rejected
(short record, high tag, invalid selector or boolean, broken span
lengths and corrupted absent-price niche). Nonzero padding was ignored.
Next trace slot 90 outcomeDeploy operation selection and payload bounds.

## Reproduce

RE-005 #3912 action-wire, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base c88ddeb98db6a12ead9fdad2051c05811cb9d4cf. Independent MIT Rust and existing lockfile.
After change

    eb2e7180f9d7a89686734caf6a1b334c3a82cf2c81f8f96aa38043170d2e92aa  src/node115-signed-action-four-field/src/string_record.rs
    5f02e78576ea7124bd2cf2c83d413a8745b78fd00935dfe1d1f774ebb0a10f7f  src/node115-signed-action-four-field/Cargo.lock

Run from repository root with Python, Capstone and rustc versions in offline.log

    python3 -B research/work-items/RE-005-node115-delayed-action-wire/trailing-stop-retracement/compare.py | diff - research/work-items/RE-005-node115-delayed-action-wire/trailing-stop-retracement/offline.log
    for opt in '' --release; do cargo test --offline --locked --manifest-path src/node115-signed-action-four-field/Cargo.toml $opt; done
    (cd research/work-items/RE-005-node115-delayed-action-wire/trailing-stop-retracement && sha256sum -c MANIFEST.sha256)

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
