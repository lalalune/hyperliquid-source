# RE-009 #3923 ABCI seek the first Exchange across unknown fields

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base 7cdbbd6daa6f9bb02a1d1aa4a5b01863b9bee24d. Independent MIT Rust
src/node115-abci/src/state/restore.rs and tests/state_restore_verify.rs.

## Evidence

Change types: non-ui

Proof of change: Previously the first unknown key stopped at its value.
seek_exchange follows the ignored-value loop, including consecutive
unknown fields, through the next Exchange dispatch or failure. A map
exhausted after skips reports missing field. For 81a178cdff the base
root reader and key reader left cdff. The new loop drains both bytes
and returns tag 1 with 0x63f8470. Although the static text is identical,
the 0x64622f0 descriptor used for truncated lengths would be wrong.

Runtime logs: offline.log includes focused ELF VA disassembly, FDEs,
tables and depth | input | target | Rust rows. As in sibling map-keys,
interpret from 0x3266520 using the RE-016 machine. The call at 0x32667d7
enters 0x31d5e50, whose scalar call resolves via 0x64dff68. Only tag 9
resumes at 0x326670d. Invalid UTF-8 in ignored text also resumes.
Compare bytes consumed, depth and active error fields including packed
C1, or RSI/EDX and map/array dispatch before calling 0x32caf70. Remaining
count inferred from stack count minus EBP index minus one for maps,
EBP minus one for arrays. Missing-field formatting uses the checked
template and argument stub from root-containers. No node execution.

Test results: At repository root with logged tool versions and crate lock

    P=research/work-items/RE-009-i3923-state-restore-height-verify
    for n in seek-exchange map-keys; do
        python3 $P/$n/replay.py >work/$n-check
        cmp work/$n-check $P/$n/offline.log
    done
    cd src/node115-abci
    cargo +1.95.0 test --offline --locked
    cargo +1.95.0 test --offline --locked --release --test state_restore_verify

366/366 at opt 0 and 3. Bit flips affecting numeric EOF descriptor,
short text and binary body diagnostics and reserved marker changed
84, 24, 18 and 8 rows. Previous 714 cases reproduced. Debug passed
139 with one ignored. Release restore passed 26. make verify passed
before manifest addition. catalogue-check reported stale README.md.
No compiled comparison, masks, registration or gate. Nested ignored
values, extensions and unsupported keys defer. Exchange materialization
and duplicate fields remain open. Next trace nested ignored values.
