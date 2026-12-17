# RE-007: node 115 per-user position event push 0x4487db0 (extent mismatch, partial)

**Superseded:** [RE-007-node115-rest-order](../RE-007-node115-rest-order/README.md) matches this
function exactly, with the tree search out of line.

Target: node 115 (a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301),
complete .eh_frame FDE 0x4487db0..0x4487f9a (490 B), component risk.

Result: **partial, not a match.** The clean-room rebuild in
src/node115-risk-user-pos-apply compiles this function to 553 B, so the window is
registered with comparison_mode extent-mismatch. That adds 490 target bytes to the
measured risk denominator as unmatched. It gives no aligned-byte credit.

## Observed in the target

- Direct calls, in order (offline.log): 0x4716be0 (user-state lookup; the 20-byte user key is
  copied to the stack and passed by value), 0x35be560 (B-tree search_tree, already registered),
  0x455cb20 (VecDeque binary_search_by), 0x420adb0 (fallback that returns its result through an
  out-pointer) and 0x4483bb0 (push of the assembled record). Two GOT calls follow; one is the
  bounds-check panic.
- Bounds panic location, decoded from the target (offline.log):
  l1/src/clearinghouse/oracle/oracle.rs:433:18, the row index asset % 10000 into a Vec of 96-byte rows.

## Inferred, not observed

All names; that 0x4716be0 wraps an IndexMap get; that the other GOT call forces a LazyLock
holding an empty default user state; the Pos and record layouts (Pos lev u32 at +4, szi at
+0x10; a repr(C) record of 0x41 bytes); that 0x420adb0 computes a default leverage.
src/node115-risk-user-pos-apply/src/main.rs models these.

## How the rebuild differs

shape.py output (offline.log): the first 13 bytes (6 instructions) are identical. The build has
140 instructions and 4 direct calls; the target has 123 and 5. The missing call is the B-tree
search_tree: the target calls it, the build inlines it. Codegen-unit counts, lto off, a separate
library crate and extra callers did not keep it out of line in scratch builds (not committed,
no numbers claimed). Register allocation and frame layout differ from that point on.

## Harness (not part of the comparison)

Seven extra #[inline(never)] callers of L1Map::get and IndexMap::get (ops::p1..p3,
other::o1..o4), referenced through black_box, keep the binary_search_by and lookup
instances out of line, as in the target.

## Reproduce

    python3 research/work-items/RE-007-node115-risk-user-pos-apply/verify.py --rebuild --report
    python3 research/work-items/RE-007-node115-risk-user-pos-apply/shape.py
    python3 research/work-items/RE-007-node115-risk-user-pos-apply/calls.py
    python3 -m pytest -q tests/test_risk_user_pos_apply_115.py

offline.log has the exact commands and outputs. No captured binary was executed.
