# RE-009 #3923 ABCI ignored checkpoint extension values

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base 0ade06f7ae6e18e10a5e7368d5d8ce5d228112df. Independent MIT implementation
in src/node115-abci/src/state/restore.rs and tests/state_restore_verify.rs.

## Evidence

Change types: non-ui

Proof of change: seek_exchange previously deferred all eight extension
markers after the unknown key. For 81a178d5ff00 at depth 32 it now
consumes five bytes, leaving 00 with tag 1 and 0x2500000003. C7 length
zero still consumes a type and can resume at the next exchange key.

Runtime logs: offline.log records ELF VAs, unwind ranges, target bytes,
signed offset tables and depth | input | target | Rust. Root call
0x32667d7 enters 0x31d5e50. Secondary switch 0x6d7238 indexes marker
minus 199. Fixed sizes or big endian lengths join at 0x31d63be.
Depth exhaustion leaves zero and returns tag 8. Otherwise 0x31d6420
restores depth even for absent type (descriptor 0x64622f0) and short
body. Cursor commits type separately. Rust restores before checking
the two slices since no intervening callback observes depth.

Test results: From repo root using logged tool versions and crate lock

    P=research/work-items/RE-009-i3923-state-restore-height-verify
    python3 $P/ignored-extension/replay.py >work/ext-check
    cmp work/ext-check $P/ignored-extension/offline.log
    cd src/node115-abci
    cargo +1.95.0 test --offline --locked --test state_restore_verify
    cargo +1.95.0 test --offline --locked --release --test state_restore_verify

26 passed each. Same offline RE-016 instruction interpreter and Rust probe
as sibling seek-exchange, same checked formatter stub and Exchange call
stops. Compared cursor, depth and dispatch or active diagnostic fields
(tag 8 has no payload). 300/300 at each of opt 0 and 3. Single-bit
changes to fixext8 size, body error, depth tag and type EOF changed
4, 102, 93 and 28 cases. No captured execution, compiled byte comparison,
normalization, window or gate claim. Nested ignored containers are next.
Exchange decoding and non-text/non-binary root keys remain open.
