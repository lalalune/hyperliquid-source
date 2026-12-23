# RE-012 #3927 interrupted chain and root lookup failure

Node-runtime on Linux x86-64 #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base b81daafc3000f85a98675e8d75a49544025a5f03. Independent MIT Rust
in src/node-runtime/src/cli.rs and tests/root_long_miss.rs.

## Evidence

Change types: non-ui

Proof of change: runtime parse_args swallowed an unrecognized root long
option as the pending chain value. The root lookup must fail even when
a previous chain spelling would fail validation or a child would fail.
The command-only API retains its own error wording and no display action.

The static replay from ../pending-unknown/check.py authenticates the ELF,
FDEs and calls in target.log. As established in ../pending-unknown, chain
at 0x92a7be has settings 0x425. With separate input the tag at 0x163a37a
is one. For a double dash of length above two the classifier at 0x162ce33
returns one via 0x162ce4f. Thus the branch at 0x1631290 bypasses consumption.
After suffix splitting at 0x1631b16 none of the four test options matches
chain, help or version. Exhaustion at 0x1631bcc and 0x1631d6c, with bits
18 and 35 clear, leads through 0x1631f8d to the unknown argument formatter.
Kind one returns via 0x163207a before recursion or validation. Attached
values instead reach the chain callback documented in the parent packet.

## Reproduce

From repository root, Python 3.12 and Rust/Cargo 1.95.0 debug, offline.
Run with the test on base and then on the changed tree.

    p=research/work-items/RE-012-node115-cli-command-factory/root-chain/runtime-long-miss
    python3 -B "$p/../pending-unknown/check.py" | diff - "$p/target.log"
    bash "$p/test.sh" >work/misspost 2>&1

Runtime logs: before.log and after.log keep hashes and test output,
omitting dependency warnings and build chatter. As in runtime-missing
the isolated copy resolves Cargo.lock offline to SHA-256
6df77b17e051f2294a9f42529b6661eaafb577db259eefa92d850ad7b1c647ea.
Only parser tests run. No captured execution or command effects.

## Results and limitations

16/16 wrong error classes before, 0/16 after. Four attached controls
remain invalid chains. Six static mutations rejected. No byte comparison
of the Rust build, masking, helper closure, registration or gate claim.
Next trace occurrence accounting when the interrupt itself names chain.
