# RE-009 #3923 ABCI unit and boolean checkpoint identifiers

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base 62093a1469a6071d0364ec3e142564d6344d6568. Independent MIT Rust
in src/node115-abci/src/state/restore.rs and tests/state_restore_verify.rs.

## Evidence

Change types: non-ui

Proof of change: before.log shows the depth-2 decoder deferring all three
keys at offset 1. Now seek_exchange consumes c0, c2 or c3, retains depth
1 and returns owned tag 6 before attempting to read the value. The test
for deferred dispatch now uses an unimplemented floating point key.

Runtime logs: offline.log records FDEs, ELF VA disassembly, tables,
depth | input hex | static target | Rust. Interpret from 3266520 (call
422e6aa) via 32667a7 and relocated slot 64e4228 to 33e4c40. Dispatch
770004 leads to 33e4e47 for unit and 33e4e31/35 for false/true. Visitor
3b9a120 writes kind 7 and 3b94270 writes kind 0 with payload at +1.
At format boundary 141e3a0 verify callbacks and vtable. Reconstruct
text using table 945134 and ELF templates. Unit uses ten bytes at
9451e8. For booleans separately interpret 16896b0 through its final
string write boundary to obtain the selected pointer and length.
Compare active text, tag, synthetic allocation handle, cursor and depth.
No captured execution, allocator comparison or wire encoding claim.

Test results: from root with logged tools and crate lock

    P=research/work-items/RE-009-i3923-state-restore-height-verify
    rustc +1.95.0 --edition=2024 "$P/signed-keys/probe.rs" -o work/key
    printf '2 129 192\n2 129 194\n2 129 195\n' | work/key
    for n in signed-keys unit-bool-keys; do
        python3 "$P/$n/replay.py" >work/$n.log
        cmp work/$n.log "$P/$n/offline.log"
    done
    cd src/node115-abci
    cargo +1.95.0 test --locked --offline
    cargo +1.95.0 test --locked --offline --release --test state_restore_verify

Use base source for before.log. See tests.log for counts. 144/144 each
at opt 0 and 3 across four depths, four map prefixes including a preceding
ignored pair and maximum map32, and three suffixes. Changing the true
immediate and reversing the display condition affected 48 and 96 rows.
No compiled comparisons, masks, registrations or gates. Next resolve
float diagnostics and the first Exchange decode branch at 32caf70.
