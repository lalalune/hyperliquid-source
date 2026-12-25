# RE-012 #3927 pending child occurrences in the hl-node front end

Node-runtime, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 34c7e10239b65695b4e104aa9e1212f7b9655b0a. Independent MIT Rust
in src/hl-node/src/cli.rs and tests/interrupted_child.rs.

## Evidence

Change types: non-ui

Proof of change: after the runtime correction the front end still
rejected --replica-cmds-style --replica-cmds-style=bad as missing.
A trailing bare occurrence also exited immediately without looking
at earlier values. The command parser now checks the whole key before
reporting absence and validates supplied values before a duplicate.
The four local run extensions keep missing-value handling.

The static replay extends ../runtime-interrupted-child (see its README
for field derivation and corruption controls). At linked ELF VAs the
equal-key increment at 0x1667736 and value length check at 0x164eefb
read different qwords. A nonzero length skips missing-value rejection
via 0x164ef0d. Slot +40 at 0x1651585 precedes 0x1651a06. The replay
also follows the child display call at 0x1631e19 to 0x16382c0, checks
the help and overlapping version comparisons, and resolves the lookup
miss call at 0x1631f8d. The early exits to 0x1634435 and 0x16344a0
bypass validation at 0x16343d1. These observations predict the error
variants and display actions checked by the fixture with ordinary
settings, valid parent and valid positional input.

## Reproduce

From repository root, Python 3.12.3, rustc/Cargo 1.95.0. Add just
the new fixture to base for the first test and apply the source change
for the second.

    p=research/work-items/RE-012-node115-cli-command-factory/frontend-interrupted-child
    python3 -B "$p/trace.py" | diff - "$p/target.log"
    bash "$p/test.sh" >work/hicpre2 2>&1  # base assertion failure
    bash "$p/test.sh" >work/hicpost 2>&1

Runtime logs: before.log and after.log retain versions, input digests
and offline tests without dependency chatter. target.log retains the
original instruction bytes, FDEs and resolved slots. No captured
execution or parsed command side effects.

## Results and limitations

Test results: 64/64 mismatches before and 0/64 after. All 14 tests
passed including local run, display, unknown and missing controls.
A preliminary cargo test --locked --offline --manifest-path src/hl-node/Cargo.toml
--test interrupted_child --test pending_child --test pending_run_values
--test child_switches --test local_run_option_values --test pending_short
-- --test-threads=1 --nocapture stopped at lock resolution (locked.log).
The replay instead builds the unmodified CLI module directly with rustc
and the real dependencies emitted by locked offline node-runtime Cargo.
No full hl-node build, byte comparison, masking, helper closure, registration
or gate claimed. Ties across keys remain open. Next follow standalone
-- through the root scanner into command selection.
