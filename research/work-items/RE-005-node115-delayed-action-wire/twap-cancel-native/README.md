# RE-005 #3912 action-wire delayed TWAP cancellation

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on base c0acc561e18ac1e25ee75cb50f9c8806c3380048. Independent MIT Rust
in src/node115-signed-action-four-field/src/delayed.rs, tested SHA-256
6288603b35ae184e5bedc0d5e6d09dea7a933e0af00cb5d17ca37a14dd771cec.

## Evidence

Change types: non-ui

Proof of change: both delayed callers (calls at ELF VAs 0x27559fb and
0x2755d56) serialize an action at record +16. At 0x2bcbbf0 subtracting
134 from tag 169 selects entry 35 at 0x609668. Arm 0x2bcc42c skips the
tag and calls 0x29ab270 at 0x2bcc491. Loads at 0x29ab33a and 0x29ab390
pass the u32 at action+16 before the u64 at +8 to 0x25e9f10. The
projection connects these fields to the existing delayed writer, including
array mode, where field names disappear. This extends the standalone
RE-010 TWAP encoder coverage to native records and their callers.

Test results: before.log retains the base summary and first failure (run
compare.py with base src in place). All 320 valid requests were rejected.
Afterwards both target writer paths agreed for 160/160 cases crossing
eight assets, ten identifiers and two modes. Rust matched 320/320 direct
and outer results. All 800 invalid requests rejected, including truncated
fields and tags with identical low bytes. Short slices and corrupt tags
are adapter policy. 31 tests per profile passed.

Runtime logs: offline.log includes raw instruction bytes, FDE bounds,
dispatch data, inner bytes and outer hashes. Text file offsets are VAs
minus 4096. tests.log omits the checkout prefix.

## Reproduce

From repository root on Linux x86-64 with versions in offline.log,
unchanged lockfile and the existing type-only-and-schedule static
interpreter driver, account-vault-records probe and wei-record-dispatch
rustc --edition=2021 -O build.

    p=research/work-items/RE-005-node115-delayed-action-wire/twap-cancel-native
    python3 "$p/compare.py" | diff - "$p/offline.log"
    for opt in '' --release; do cargo test --locked --offline --manifest-path src/node115-signed-action-four-field/Cargo.toml $opt; done
    (cd "$p" && sha256sum -c MANIFEST.sha256)

Successful preallocated paths only. No captured execution, compiler byte
comparison, masks, relocation or helper closure, or gate request. Next
trace order details and quantity formatting at slot 36.
