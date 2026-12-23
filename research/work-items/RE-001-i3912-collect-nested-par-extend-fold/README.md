# RE-001-i3912-collect-nested-par-extend-fold

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only;
the captured binary was never run. Issue #3912 (found on the action-wire part list p03).

## Result (check.log)

| Target | Function | Bytes | Outside relocations | CFI | LSDA |
|---|---|---:|---:|---|---|
| 0x3713530..0x37136cb | rayon 1.10.0 `Folder::consume_iter` of a `MapFolder` over `CollectResult<Vec<Option<E>>>` | 411 | 363/363, 12 fields | 16/16 rows | 48 bytes raw-equal |

365 of 411 bytes are raw-equal; the other 46 lie inside the 12 relocation fields. **Matches outside relocations**; 1 new window.
The panic text (too many values pushed to consumer) and its rayon Location (src/iter/collect/consumer.rs:126:9) are equal.

## Observations
- One caller: 0x3ec1c0c in the registered rayon bridge helper 0x3ec1b80. The loop walks 40-byte items; for each it reads the
  pointer at +0x20, copies a byte flag reached through the closure environment to the stack, takes the slice at +0x18/+0x20
  of the pointee, starts an empty Vec with dangling pointer 0x10 (16-byte element alignment) and calls the registered
  `par_extend` 0x3d9d160 (RE-002-node115-rayon-par-extend), then writes the Vec into the collect target.
- Unwind paths call 0x452c850 and 0x36cf2f0 (both `drop_in_place` of a `Vec<Option<E>>`, 226 B) and 0x36d3e10
  (`CollectResult` drop, 320 B).
- The slice is read before the Vec is created, which is the order of `collect::<Vec<_>>` (iterator first, then
  `Vec::new` and `par_extend`); writing `Vec::new` before the iterator moves one load (seen in an earlier probe build; that output is not committed).

## Build
`rayon/` is the RE-009-i3923-rayon-collect-reduce-vec-115 stand-in crate with E aligned to 16 (from the dangling pointer)
and a second entry `batch2`: `items.par_iter().map(... let f = *flag; it.r.xs.par_iter().map(... ext2(x, &f)).collect())
.collect()` over repr(C) stand-ins for the 40-byte item and its pointee (offline.log shows the diff). `check.py` is the
RE-009 checker with only the target list changed (without `--offline`, so cargo may fetch the locked registry crates).
Item, pointee, element and flag types are layout stand-ins; the first-party types and callee bodies are not claimed.

## Owner
Component foundation, dependency vendored-crates (rayon monomorphization, like the bridge helper that calls it). The inlined
map closure is first-party code whose owner is not established here.

## Reproduce
`python3 -B research/work-items/RE-001-i3912-collect-nested-par-extend-fold/check.py`, compared with check.log by diff
(offline.log). `tests/test_i3912_collect_nested_par_extend_fold.py` checks the stored body against #115 without a build.
