# RE-005 #3912 action-wire raw transaction payload through DelayedAction

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
base 5e66f50ac629f4f4179f2c428f1bcdab955385dc. Independent MIT Rust
src/node115-signed-action-four-field/src/delayed.rs tested digest
568df6b2c2a7216dd12a59f95194c01adf721d5296f086cffc319c904c19ccac.
Cargo.lock 5f02e78576ea7124bd2cf2c83d413a8745b78fd00935dfe1d1f774ebb0a10f7f.

## Evidence

Change types: non-ui

Proof of change: native tag 142 selects slot 8 at 0x6095fc and arm
0x2bcd7e4. The writer at 0x29aad30 passes the body at record+8 and
name length 11 to 0x22781c0, bypassing the length-10 special case.
0x22781fb reads serializer+26 independently of the map flag at +27.
Body+8 and +16 supply pointer and byte length. On the binary path
0x227826f passes the low dword to 0x25e80c0 (thresholds 256 and
65536) and 0x22782a3 copies the original length for nonempty input.
0x2a315bb computes twice the length plus two and 0x2a315f4 writes
the 0x prefix. The formatted result passes through 0x25e8bf0.

The direct API defaults to binary. Both delayed formats propagate
human readability to the action and reuse byte encoding for the Evm
broadcaster. Snapshot, pointer overflow and u32 size limits are adapter
policy. No transaction parsing, signing or submission.

Test results: before.log shows all 3200 requests rejected on base.
256 paired 0x2755900 and 0x2755c50 images agree across 32 flags and
eight lengths including empty, hex str8 and str16 transitions, and
bin8 to bin16. All 256 delayed and 128 direct results matched. All
2816 truncation, tag and span controls rejected. 36 Rust tests passed
per profile including bin32 threshold (instruction-backed, outside
the differential corpus). reserve-weight-destination replay unchanged.
Initial make verify passed and catalogue-check flagged shared README.md.

## Reproduce

From repository root on Linux x86-64 with the versions printed in offline.log.
The offline x86 model uses synthetic memory and preallocated outputs.
The probe uses rustc --edition=2021 -O via wei-record-dispatch/check.py.
Run the same compare.py on base for the summary and first failure in before.log.

    q=research/work-items/RE-005-node115-delayed-action-wire/evm-raw-data
    python3 -B "$q/compare.py" | diff - "$q/offline.log"
    (cd "$q" && sha256sum -c MANIFEST.sha256)
    for opt in '' --release; do cargo test --offline --locked --manifest-path src/node115-signed-action-four-field/Cargo.toml $opt; done

Runtime logs: offline.log includes ELF VAs, raw dispatch and helper instructions,
FDE hashes and comparison results. Text file offsets equal VA minus 4096.
tests.log covers both profiles with checkout prefix removed. No captured
execution, compiled comparison, normalization masks, allocator or transitive
helper equivalence. No gate or window proposed.
Next trace the data newtype call from 0x245b4b0 for sendToEvmWithData.
