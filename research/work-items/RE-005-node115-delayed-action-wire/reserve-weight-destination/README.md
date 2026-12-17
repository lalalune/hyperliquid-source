# RE-005 #3912 action-wire reserveRequestWeight destination

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
base 9b7f90a0af6d54afd0e8c5b5ecab9c0c9bdc2c2e. Independent MIT Rust
src/node115-signed-action-four-field/src/delayed.rs tested digest
55d6c6bdc8d4a2fd704badc075a625ffb3d6debd07c160e2fee45f927e81419f.
Cargo.lock 5f02e78576ea7124bd2cf2c83d413a8745b78fd00935dfe1d1f774ebb0a10f7f.

## Evidence

Change types: non-ui

Proof of change: 0x2bcbbf0 selects slot 66 for native tag 200.
The body starts after the tag word. 0x291876d reads body+8 and
0x2918772 adds one for the payload field count passed to 0x26100c0.
0x29187f0 loads the full weight into the uint writer. 0x291880c
skips destination when absent. 0x2918866 advances nine bytes, then
0x291888e requests 42 bytes for 20 input bytes via the relative slot
for 0x2eabb50. The resulting lowercase address is a string in both
modes. The adapter rejects unknown selectors and truncated records.

Test results: 64 cases through 0x2755900 and 0x2755c50, both selectors
across 32 envelope flags. Base rejected every request. All 128 valid
prefixed action and delayed outputs now match, 448 invalid requests
rejected. 35 tests passed per profile. Initial make doctor and make
verify passed, catalogue-check reported stale shared README.md.

## Reproduce

From repository root on Linux x86-64 with the versions printed in offline.log.
The offline x86 model uses synthetic memory and preallocated outputs.
The probe uses rustc --edition=2021 -O via wei-record-dispatch/check.py.
Run the same compare.py on base for the summary and first failure in before.log.

    q=research/work-items/RE-005-node115-delayed-action-wire/reserve-weight-destination
    python3 -B "$q/compare.py" | diff - "$q/offline.log"
    (cd "$q" && sha256sum -c MANIFEST.sha256)
    for opt in '' --release; do cargo test --offline --locked --manifest-path src/node115-signed-action-four-field/Cargo.toml $opt; done

Runtime logs: offline.log includes ELF VAs, raw dispatch and helper instructions,
FDE hashes and comparison results. Text file offsets equal VA minus 4096.
tests.log covers both profiles with checkout prefix removed. No captured
execution, compiled comparison, normalization masks, allocator or transitive
helper equivalence. No gate or window proposed.
Next check the human-readable switch for evmRawTx at 0x22781fb.
