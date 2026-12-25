# RE-012 #3927 interrupted child values in node-runtime

Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 3fe38c677f343227f79181576ffd3ed59adf355f. Independent MIT Rust
in src/node-runtime/src/cli.rs and tests/interrupted_child.rs.

## Evidence

Change types: non-ui

Proof of change: a bare --commission-bps followed by --commission-bps=x
used to mask the decimal error. A valid 42 instead requires rejection
on count. Both cases exercise the selected profile with its positional
state present. The same issue affects both startup output options.

Observations in target.log use linked ELF VAs and actual FDE bounds.
The recursive call at 0x1633e56 reuses the scanner. For all six optional
profile declarations and two common options the setting is 0x424.
See ../pending-child for the classifier local and the common declaration
mapping in ../../RE-012-node115-cli-common-settings/run-values. With
a second long option, 0x162ce4f returns true and 0x1631290 skips pending
value consumption. A bare occurrence skips storage via 0x163a116 but
joins the call at 0x163a239. Equal keys branch at 0x1667615 to increment
the qword at bucket end minus eight. The pending EOF check at 0x164eefb (nonzero skips to 0x164ef2d)
and matched option check at 0x1650c72 concern value presence. The latter
uses the separate length at minus sixteen loaded at 0x165019f.
The stride-24 value loop invokes slot 40 at 0x1651585 before the count
test at 0x1651a06. Callback failure branches at 0x165159a. Count two
and mask 2 clear lead to 0x1674f30. Flipping that bit disables this path.
The replay also rejects slot 24 for each of six callback bindings.

## Reproduce

From repository root, Python 3.12.3 and Cargo/rustc 1.95.0 debug.
Run the test first with just the new fixture added to base, then
with the parser change. No captured execution or command effects.

    p=research/work-items/RE-012-node115-cli-command-factory/runtime-interrupted-child
    python3 -B "$p/trace.py" | diff - "$p/target.log"
    bash "$p/test.sh" >work/icpre2 2>&1  # base assertion failure
    bash "$p/test.sh" >work/icpost 2>&1

Runtime logs: before.log and after.log retain input hashes and test
output excluding dependency chatter. An initial fixture build failed
E0277 before the corrected baseline. The matrix covers attached,
separate, trailing bare and two interrupted occurrences. Controls
include two bare tokens with no value and a following unknown option.

## Results and limitations

Test results: 64/64 mismatches before and 0/64 after, eight tests
passed. This compares projected diagnostic categories against static
branch analysis. No cross-key ordering, byte comparison, masks,
helper closure, registration or gate claimed. Next verify the same
transition through the hl-node action parser.
