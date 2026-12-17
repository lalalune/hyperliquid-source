# RE-009 #3923 ABCI first checkpoint map key

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base bcca64a37cc461e1e7883bc8abe25cadd3b299e7. Independent MIT Rust in
src/node115-abci/src/state/restore.rs with tests/state_restore_verify.rs.

## Evidence

Change types: non-ui

Proof of change: Previously read_root_prefix stopped before the first
key. read_root_key now advances past fixstr, str8/16/32 or bin8/16/32
and distinguishes Exchange from ignored fields. For 81a865786368616e676521
the cursor advances from 1 to 10 and leaves 21. Missing marker, incomplete
length and incomplete body propagate distinct tag/word pairs.

Runtime logs: offline.log records ELF VAs, FDEs, jump entries, focused
instructions and differential rows (depth | input | target | Rust).
From the loader call at 0x422e6aa, statically interpret 0x3266520 with
the RE-016 machine through error return or stop at the actual callee.
Check decoder RSI and EDX 0 at 0x32caf70 or 1 at 0x31d5e50. The UTF-8
helper resolves via 0x64dfca8. Both its outcomes and the binary branch
test eight bytes, permitting a single slice equality in Rust. Check
consumption, unchanged initial span, depth, and active error tag and
word only. Short lengths drain at 0x326754d. Short bodies branch before
cursor update to 0x32675af. No captured execution.

Test results: Run at repository root using logged versions and crate lock

    P=research/work-items/RE-009-i3923-state-restore-height-verify/map-keys
    python3 $P/replay.py >work/map-key-check
    cmp work/map-key-check $P/offline.log
    cd src/node115-abci
    cargo +1.95.0 test --offline --locked --test state_restore_verify

714/714 at opt 0 and 3. Bit flips in text constant, binary first byte,
binary length and body error word changed 24, 18, 18 and 186 rows.
25 debug tests passed. No byte comparison, masks, registration or gate.
Cached or other key markers defer. No duplicate or value semantics
claimed. Next trace ignored values and missing Exchange values.
