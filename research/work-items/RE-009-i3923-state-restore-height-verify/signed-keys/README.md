# RE-009 #3923 ABCI signed identifiers during checkpoint restore

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base a9ff10a2e3c3af4c8b6956a5f127a1c231642fec. Independent MIT implementation
in src/node115-abci/src/state/restore.rs and tests/state_restore_verify.rs.

## Evidence

Change types: non-ui

Proof of change: at depth 2 the map 81 e0 previously deferred with its
key unread. It now consumes two bytes total, retains depth 1 and reports
integer -32. Even signed zero fails before the Exchange value.

Runtime logs: offline.log records ELF VAs, actual FDE extents, instructions,
tables and depth | input hex | static target | Rust. From caller 422e6aa,
interpret 3266520 through the key loop 3266718. Slot 64e4228 at 32667a7
selects 33e4c40. Its dispatch at 770004 selects signed readers. Observe
kind 2 and the extended qword at +8 from 3ba5700, 3bb1210, 3bb8fb0 and
3bb9d00. Truncated inputs drain at the short-read paths to 33e4dfe.
The RE-016 interpreter stops on opcode 0xfbe at 3ba5708. Packet-only
step handles the byte and word MOVSX instructions and MOVZX controls
using checked encodings. Stop formatting at 141e3a0, check callbacks
and vtable, infer signed decimal from 5c4f49f and 1689590, substitute
ELF literals and a synthetic allocation. Compare active error fields,
text, cursor and depth. No captured execution or allocator comparison.

Test results: from repository root with logged tool versions and crate lock

    P=research/work-items/RE-009-i3923-state-restore-height-verify/signed-keys
    rustc +1.95.0 --edition=2024 "$P/probe.rs" -o work/key
    echo '2 129 224' | work/key
    python3 "$P/replay.py" >work/signed.log
    cmp work/signed.log "$P/offline.log"
    cd src/node115-abci
    cargo +1.95.0 test --locked --offline
    cargo +1.95.0 test --locked --offline --release --test state_restore_verify

Use the probe against base restore.rs for before.log. See tests.log for
suite counts. 2592/2592 matches each at opt levels 0 and 3 including every
negative fixint and i8, wider extrema, incomplete widths and ignored pairs.
Zero extension and narrowing BSWAP changed 1284, 32 and 60 cases.
No compiled comparison, masks, registration or gate. Next trace unit
and boolean key visitors. Exchange materialization remains unresolved.
