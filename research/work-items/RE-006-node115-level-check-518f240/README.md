# RE-006 node #115: level self-check `0x518f240` (partial, narrows to 9 structural lines)

- Component: `orderbook` (RE-006, #3915). Status: partial near-miss packet. No window is registered and no gate changes.
- Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
  FDE `[0x518f240, 0x518f82b)`, 1515 B. Its only Location operand with a first-party path is `l1/book/level.rs:32:54`
  (`RE-001-node115-loc-edge-518f7f6`). Not registered in `research/byte-windows.json` or in any shard
  (`research/work-items/RE-006-node115-orderbook-fde-rebuild/uncovered.py` lists it).
- Result: a cargo/ThinLTO rebuild of `crate/` (rustc 1.95.0) yields a 1499 B body. It is **9 structural / 11 exact
  normalized lines** from the target, so it is not equal (`offline.log`).

## Observations (from the disassembly, see `offline.log`)

- Callers: `0x58e74c0` (the disabled crossed-book check, `RE-006-node115-modify-cancel-replace`) calls it twice:
  `rsi = r15`, `edx = 0` or `1`, `rcx = [rax]` (a price), `r8 = r14` (order slab). Arguments 2-4 are never read.
- `rdi` is a 0x80-byte level. At `+0x50` the priority map is a VecDeque-or-BTreeMap enum whose Large variant
  occupies the capacity niche (`neg; jno`). The Small ring has 24-byte rows. The Large B-tree node layout:
  keys `16 B x 11` at `+0`, vals at `+0xb8`, parent at `+0xb0`, parent_idx at `+0x110`, len at `+0x112`,
  edges at `+0x118`. The map is walked from the back (`next_back`) in both variants.
- For each `(key, idx)`, the function skips the entry unless `idx < slab.len` and slot tag `!= 2`. It then
  scans the order ring at `+0x30` (32-byte rows) for a row whose `u32` at `+8` and `u64` at `+0` equal the key.
  Both outcomes continue the walk, so the result is unused.
- It then follows the order links from the `Option<usize>` at `+0x20/+0x28`. While the slot is live it tests
  the `i64` at order `+0xb0` (`js` leads to `unwrap_failed` with the 43-byte `Result::unwrap()` message and
  Location `level.rs:32:54`, which is an `i64 -> u64` try_from), and it follows `next` at order `+0x10/+0x18`.
- The function returns nothing. Only the loops (which are not provably finite) and the panic edges remain.

## Inference

- The source shape is `for (&key, &i) in priorities.iter().rev() { if orders.get(i).is_some() { ring.iter().any(|e| e.key == key) } }`
  followed by a linked walk calling `u64::try_from(order.sz).unwrap()`. All of it is discarded. The likely
  cause is a check whose consumer (an assertion or log) is compiled out.
- The key must be bound **by value in the pattern** (`(&key, &i)`). Binding `k` and copying inside the arm costs
  5 lines (`copy_key_in_arm`, 14). Comparing fields separately or comparing `*k` costs 90 lines.
- The codegen depends on the codegen-unit context. Without the `L1Map<PriorityKey, usize>::remove` root, or with
  `codegen-units = 1`, the same function builds 1779 B / 432 lines (`no_premove_root`, `cgu1`).

## Unknowns (the 9 remaining lines)

- In the target, the 43-byte `unwrap_failed` block comes **before** the two `Option::unwrap` panics from
  btree `navigate.rs` (546:52 and 166:35). The probe places the 546:52 panic first.
  `check.py --panics` lists the cold blocks after the last `ret` in layout order, with the branch that reaches
  each one. The target lays them out in **reverse** order of their branch sites (ranks 3, 2, 1: `unwrap_failed`,
  546:52, 166:35). The probe gives ranks 2, 3, 1. No source spelling tried so far changes the probe's order
  (`offline.log`, run 15 sweep: `for_each`, `if_let_some`, `try_into`, `tail_match`, the linked walk in an
  `#[inline]` helper, `debug = 1`, `codegen-units = 64` and `panic = "abort"` all stay at 9 / 11).
  Other spellings make it worse: the walk in a closure (37), `filter` before the loop body (208), `find` (171),
  `position` (232), `codegen-units = 4` (553), `codegen-units = 1` (432). Inference: the order comes from IR block order
  or from a block-placement input that the probe does not reproduce. It does not come from the profile knobs tried.
- At `0x518f266`, the target sets `cl` and moves it to `bpl`. The probe uses `setne bpl` directly
  (1 line plus nop padding). Most likely this follows from CGU or inlining context that the probe does not model.
- The real key and ring-row types, the field names and what consumed the results are not known.

## Reproduce

```bash
python3 research/work-items/RE-006-node115-level-check-518f240/check.py             # static: bodies.bin vs target
python3 research/work-items/RE-006-node115-level-check-518f240/check.py --build     # cargo +1.95.0 --locked
python3 research/work-items/RE-006-node115-level-check-518f240/check.py --variants  # one-edit variants
python3 research/work-items/RE-006-node115-level-check-518f240/check.py --diff
python3 research/work-items/RE-006-node115-level-check-518f240/check.py --panics  # cold-block layout order
python3 -m unittest tests.test_level_check_518f240_115 -v
(cd research/work-items/RE-006-node115-level-check-518f240 && sha256sum -c MANIFEST.sha256)
```

The crate uses the cargo setup of `RE-006-node115-level-map-l1map/variant`: the same `Cargo.toml` and
`Cargo.lock`, and its `mymap.rs` (a copy of the foundation `L1Map`) plus a `DoubleEndedIterator` for `Iter`.
`lto = "thin"`, `overflow-checks = true`, tikv-jemallocator 0.6.0. A fresh cargo cache needs crates.io once for `cc`.
Diffs use the normalizers of `RE-006-node115-link-cgu-a-twins/verify.py`. "Exact" masks rip displacements and
branch/call targets. "Structural" also masks registers and `rsp` offsets.
