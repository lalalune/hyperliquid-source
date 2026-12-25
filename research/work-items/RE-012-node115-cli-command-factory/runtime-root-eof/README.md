# RE-012 #3927 | Pending root options at end of input

Component node-runtime. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 182798e7465d540736ff1f8a537a903de3e64e24. Independent MIT edits to
src/node-runtime/src/cli.rs and tests/root_eof.rs.

## Evidence

Change types: non-ui

Runtime logs: target.log retains linked ELF VAs, FDE extents and bytes.
The replay rechecks the two long declarations and occurrence path in
../runtime-cross-options and the renderer and entry diagnostic bindings
in RE-012-node115-cli-empty-help. See ../runtime-root-terminator for the
marker setting and RE-012-node115-cli-version-labels/pending-chain for
the initial settings word and scanner caller.

The missing link was the pending tag. 0x1631c90 calls 0x163a070 through
a relocated slot with result at rsp+0x70. Bare success writes tag 1 at
+8 (0x163a37a), attached success writes 6. The caller loads +8 into r13.
After the success sentinel check, last-name updates converge at 0x163291b.
Both tags satisfy unsigned (tag - 2) >= 4, including wrap for 1. Thus
0x1632945 jumps to 0x1631865. Both cleanup paths return to 0x1631140.
The two exhaustion edges at 0x1631177 and 0x16311a1 reach 0x1632f83.

rsp+0x260 starts clear at 0x163112d. Neither option path visits the
set store at 0x1632e50. The test at 0x1632f8d therefore falls through,
and r13 has just been reset to the no-child sentinel. Setting 28 maps
to bit 1 (clear), 26 to bit 7 (set), including after the high-bit writes
at 0x1631c64 or 0x1631235. This reaches renderer 0x16462d0 and diagnostic
kind 12 before parent validation. Flipping either setting in the model
removes that route. The earlier replay also corrupts a table row and kind.

## Reproduce

Repository root, Python 3.12.3, locked offline debug Cargo, versions
and input digests in logs. Apply only the new fixture and packet on base
for the negative run, then repeat with the runtime edit.

    q=research/work-items/RE-012-node115-cli-command-factory/runtime-root-eof
    bash "$q/replay.sh" | diff - "$q/target.log"
    bash "$q/test.sh"
    bash "$q/../runtime-cross-options/test.sh"

Proof of change: before.log records 26/36 mismatches across six prefixes,
three endings and optional final marker. after.log records all 36 matching
the missing-command category. This API returns a diagnostic string only.
No child dispatch or external I/O is needed to detect this case.

Test results: regression.log covers 11 further passes including selected
children, interrupted values, unknown names and trailing inputs. Build
warnings and local paths omitted. Existing rustfmt differences outside
the edited block left intact. No captured execution, native output text,
exit status, compiled byte comparison, normalization or gate claimed.
Next check the executable front end's selection of help for these inputs.
