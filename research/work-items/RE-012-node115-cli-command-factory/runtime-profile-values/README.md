# RE-012 #3927 profile value validation before duplicate rejection

Component node-runtime, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base ee4be4e4369a8b00bf515f2839225881a7ebacf3. MIT changes in
src/node-runtime/src/cli.rs and tests/profile_occurrences.rs.

## Evidence

Change types: non-ui

Proof of change: the runtime discarded earlier values and checked repetition
before converting the last one. It now retains prior profile values and visits
the repeated key in input order after scanning. The first failure survives.
No command is executed or profile written.

At linked ELF VAs the validation call at 0x16343d1 resolves to the FDE at
0x164df60. The vector from 0x16510cd and table at +0xb8 lead to the +40
callback at 0x1651585. The failure jump to 0x1652c1a leaves the loop.
Success advances 24 bytes and loops to 0x165117f. Count >=2 with bit 2
clear later reaches the duplicate helper at 0x1651a70. See child-occurrences
for the surrounding traversal. trace.py joins parent records.json to the
four callbacks, registration calls and 0x424 stores. The alternative +24
slot differs for each and toggling bit 2 reverses the mask decision.
The inferred precedence applies to one key. Cross-key ordering, exact
diagnostic rendering and complete helper identity remain open.

## Reproduce

From repository root, Python 3.12.3 and locked debug Rust/Cargo 1.95.0.
Run test.sh with the new tests on the base and again with the change.

    p=research/work-items/RE-012-node115-cli-command-factory/runtime-profile-values
    python3 -B "$p/trace.py" | diff - "$p/target.log"
    bash "$p/test.sh" >work/profile-check 2>&1
    sed -n '1,5p; /Running tests\/child_scope/,$p' work/profile-check

Runtime logs: pre.log and post.log retain source and lock hashes and test
output excluding build chatter. target.log retains the static bytes.

Test results: 12/16 wrong classes before, 0/16 after across three invalid
positions and all-valid triples. First-error and scan checks plus two scope
tests pass. No captured execution, byte comparison, masks, registration
or gate requested. Next check parent required-chain precedence on child errors.
