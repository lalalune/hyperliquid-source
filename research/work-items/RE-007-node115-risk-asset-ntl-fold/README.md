# RE-007: node 115 per-asset notional fold 0x37c1480 (extent mismatch, partial)

**Superseded:** [RE-007-node115-asset-notional-folds](../RE-007-node115-asset-notional-folds/README.md)
matches this function exactly. It also corrects one point below: when the size is missing, the
target adds 0 without testing the price.

Target: node 115 (a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301),
complete .eh_frame FDE 0x37c1480..0x37c16e8 (616 B), component risk.

Result: **partial, not a match.** The clean-room rebuild in
src/node115-risk-asset-ntl-fold compiles this function to 675 B, so the window is
registered with comparison_mode extent-mismatch. That adds 616 target bytes to the
measured risk denominator as unmatched. It gives no aligned-byte credit.

## Observed in the target

- Arguments: rdi = &mut Map {f: &St @0, start @8, end @0x10}, rsi = initial i64 accumulator,
  rdx = pointer to a two-word closure {&Cache, &St}. Return is Option<i64> in (rax, rdx).
- Per step: id = St.base(+0x50) * 10000 + i with checked mul/add (two GOT panic calls).
- Price: Cache word 0 when nonzero and Cache word 1 == id, else rows (Vec of 96-byte rows at
  St+0x148/+0x150/+0x158)[id % 10000] word +0x20. Bounds panic location (decoded from the
  target relocation 0x646e3e0): l1/src/clearinghouse/oracle/oracle.rs:433:18.
- Size: L1Map at St+0xf0. The deque variant calls 0x45547e0 (VecDeque binary_search_by,
  289 B, already registered), with 16-byte entries and the value at +8. Otherwise the BTreeMap
  search is inlined (keys at node+0x10, len u16 at +0xba, edges at +0xc0). A missing size adds 0.
- term = i64::try_from(px)? checked_mul size (None on failure), then acc.checked_add(term).
- Callers: 0x4487492 (in FDE 0x44868f0) and 0x4488769 (in FDE 0x44883f0).

## Inferred, not observed

All names, the field meanings, and the closure capture shape (modelled as one &Ctx
reference passed by value; the target only shows a pointer to two words).

## How the rebuild differs

shape.py output (offline.log): the first 38 bytes (14 instructions) are identical. After
that the control flow and the operations match, but register allocation and spill choices
differ: the build spills the cache pointer, while the target spills the accumulator around
the binary_search_by call. The build has 162 instructions; the target has 147.
These source rewrites all gave the same 675 B body: if-let, map_or, Some(..?),
helper methods, inline attributes, Range<u64>, operand order, and CGU padding. An
if-let body that returns Some(acc) for a missing size gives 609 B, but it loses the
target's add-zero merge block. These variants are scratch work and are not committed.

## Harness (not part of the comparison)

Iterator::try_fold is called through black_box(fn pointer), the pattern used in
RE-001-i3928-core-logic-wave3. This keeps the generic instance out of line and stops
argument promotion. Three extra L1Map::get callers keep binary_search_by out of line.
The profile sets codegen-units = 16 explicitly. In this workspace, leaving it at the
default produced a different partition and a 368 B body.

## Reproduce

    python3 research/work-items/RE-007-node115-risk-asset-ntl-fold/verify.py --rebuild --report
    python3 research/work-items/RE-007-node115-risk-asset-ntl-fold/shape.py
    python3 -m pytest -q tests/test_risk_asset_ntl_fold_115.py

offline.log has the exact commands and outputs. No captured binary was executed.
