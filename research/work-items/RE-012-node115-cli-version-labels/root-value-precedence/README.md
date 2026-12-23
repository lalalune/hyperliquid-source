# RE-012 #3927 | Root string, chain and display precedence

Component node-runtime. Target Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Independent MIT Rust in src/{node-runtime,hl-node}/src/cli.rs and
src/hl-node/tests/pending_root.rs. Reference 2cf2080ba744ff67215e650b34be837da79db7bc.

## Evidence

Change types: non-ui

Proof of change: a pending root --key swallowed -h or -V, then reported
the missing chain. Long display requests stopped at a missing key value.
Both parsers consumed -1 as a chain or as arbitrary option text.
The frontend now handles these display actions during the root scan.
Both parsers send unknown short names back through root lookup before
any root callback. No key material or wallet operations are involved.
All values are synthetic option spellings.

Observed in target.log, linked ELF virtual addresses. The sibling
pending-short-options replay checks FDEs and follows 0x16311e3 through
0x64e1b90 to the classifier, then follows 0x163180c into the short parser.
The root constructor at 0x564d700 references chain and key at 0x564d9a0
and 0x564dd11. Both registrations reach 0x1638840 via 0x64e1cf0.
The settings stores at 0x564d9d3 and 0x564dd44 differ only in the
required bit, so the same value and hyphen tests apply. The bit mutations
are repeated for the two root words. See RE-012-cli-config-115 for layout.

The setup call at 0x1631089 resolves to 0x1637ae0. The writes at
0x1637c35 and 0x1637ea5 give h and V. Their member offsets match both
short-parser comparisons. Flipping case changes the matching scalar.
0x16304e4 calls the version path. The non-sentinel branch at 0x16304f8
skips subsequent characters. The corresponding long lookup passes the
name before '=' to 0x16382c0 and exits at 0x1631e31 on a display result.
These paths assume ordinary root settings and unused short names, as
in ../pending-chain. Attached text stays inside the option token.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3 and Rust 1.95.0
using the locked offline node-runtime debug build and a fresh work/runtime.
The script compiles the frontend through the help functions and re-exports
node_runtime as in hl-node/src/lib.rs. No startup code is invoked.

    p=research/work-items/RE-012-node115-cli-version-labels/root-value-precedence
    python3 -B "$p/target.py" | diff - "$p/target.log"
    bash "$p/test.sh"

To reproduce the failure at the reference, copy the new pending_root.rs
test to work/pending_root.rs, use the sibling test.sh with pending_short
to build the base libraries, then run

    rustc --edition=2024 --test work/pending_root.rs -L work/runtime/debug/deps --extern hl_node=work/runtime/libhl_node.rlib --extern node_runtime=work/runtime/debug/libnode_runtime.rlib -o work/baseroot
    work/baseroot --test-threads=1 --nocapture

## Results and limitations

Runtime logs: before.log and after.log show the root outcomes. The old
frontend reported four missing chains and four missing option values for
the eight requests. The ten unknown-short vectors missed in both parsers.
Each requires the original frontend token and the runtime reason with the
first scalar. Attached forms and lone dash were controls. The additional
tests check existing root scope, occurrences, display and child behavior.

The target loop and format bytes support the projections. No captured
execution, linked-byte comparison, masks, new window or gate change.
The runtime command API cannot return help or version. Its rejection
of a pending display short prevents accidental option consumption.
Classification of standalone -- and multiple simultaneous errors remains
outside this result. Next trace --key followed by another root long name.

The negative run used the first increment before publication. Both
parser files and the sibling packet compare identical at the reference
and at main commit 7949edc1adabd86bbb541fa14b156d86c3932220.
The full workspace build was not required for this projection. In a
preliminary staging build a relative module and two compiler search
arguments were missing. The final replay uses Cargo's actual module tree
and passes all five dependencies to both rustc invocations.

Test results: 22 passed, zero failed. All eight display results and
20 short-miss decisions now agree. target.py reproduced target.log.
