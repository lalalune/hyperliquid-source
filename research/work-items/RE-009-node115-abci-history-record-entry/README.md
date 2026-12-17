RE-009 · ABCI history record helper, Entry instance (`0x420b9c0`)
==================================================================

- **Target binary**: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Component**: `abci`, issue #3923. Called once, from the state restore window `0x3c12800` at `0x3c12923`.
- **Result**: partial identity progress. One first-party function body is relocation-qualified: `0x420b9c0..0x420bb9c` (476 B body inside the 480 B FDE; the last 4 bytes are `int3` padding), 420/420 non-relocation bytes equal, 14 relocation fields whose destinations are read back from the ELF. No acceptance gate is flipped.

| Function | #115 range | Body bytes | Equal non-relocation bytes | Relocation fields |
| --- | --- | ---: | ---: | ---: |
| `Tracker<Entry>::record` (local name) | `0x420b9c0..0x420bb9c` | 476 | 420 / 420 | 14 |

It is the second monomorphisation of the generic helper already rebuilt in `RE-009-node115-abci-history-record` (`0x420b900`, the `BTreeSet<[u8; 20]>` instance). Before this packet the registry had no window overlapping `0x420b9c0..0x420bb9c` (`offline.log`).

Observations (from the ELF)
---------------------------

1. `self + 0x00..0x48` is cloned field by field: 16 bytes at `+0x00` are copied; at `+0x10` a two-variant value is tested for the capacity niche `i64::MIN` at `+0x10`. The non-niche arm calls `0x457f2f0` (registered `node115-rsc-457f2f0`, std `VecDeque::clone`, 40-byte elements) into a stack temporary and then moves the four words out; the niche arm clones a B-tree at `+0x18..+0x30` via `0x3920a30` (registered, `clone_subtree`) or writes an empty map. `+0x30..+0x48` is a B-tree cloned via `0x391c6a0` (registered, `clone_subtree`). Both empty-root checks panic through `core::option::unwrap_failed` with `Location` `0x646f278` = `library/alloc/src/collections/btree/map.rs:306:46`.
2. It calls `0x3cdba10(out, self + 0x48, h, &cloned)` and drops the returned value through `0x4233cd0` unless its dword tag is `2` (the `None` niche).
3. While `len(self + 0x48) > [self + 0x80]` it calls `0x3ceb5a0(out, self + 0x48)` and drops a popped value through `0x4233cd0`.
4. The landing pad drops the cloned `+0x10` value through `0x4231680` (registered `node115-w20-unattributed-b-4231680`) and resumes via the `_Unwind_Resume` PLT stub `0x63f0a50` (GOT slot `0x64ee178`); a nested panic goes to `panic_in_cleanup` (GOT `0x64df4c0 -> 0x1680cab`).

Inferences (supported by the rebuild, not proven by it)
-------------------------------------------------------

- The value type is `Entry { a: Option<u64>, set: AddrSet, map: HeightMap }` where `AddrSet` wraps `MapOrDeque<[u8; 20], (NonZeroU64, NonZeroU64)>` and `HeightMap` wraps `BTreeMap<u64, u64>`. The two newtypes and the hand-written `Clone` for `AddrSet` are what make rustc keep the `VecDeque::clone` temporary and the map-copy order seen in #115 (controls below). The real types may have different names or extra zero-sized structure; only the shape is supported.
- The names `Tracker`, `record`, `Entry`, `AddrSet`, `HeightMap`, `MapOrDeque` are local. The callee bodies `0x3cdba10` (insert, 1279 B), `0x3ceb5a0` (pop_first, 724 B) and `0x4233cd0` (`drop_in_place<Entry>`, 314 B) stay **open**; the probe versions only have the right signatures.

Rebuild
-------

`probe/src/main.rs` is compiled with `rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes --crate-type=bin -Ccodegen-units=1` and no dependencies.

Negative controls (in `offline.log` and `compiled.json`):

- `-Ccodegen-units=16`: 649 B. Rejected.
- `AddrSet` with `#[derive(Clone)]` instead of the hand-written impl: 495 B (extra stack slot). Rejected.
- `HeightMap` newtype removed: 476 B but not relocation-qualified (three stores reordered). Rejected.
- Earlier exploratory negatives (not in the log, from worker notes): no newtypes gives 460 B; nesting `set`/`map` in one struct gives 476 B with 119 raw-equal bytes.
- One opcode byte flipped: rejected by `byte_progress.compare`. One relocation displacement changed: detected by the destination readback.

Reproduce
---------

```
python3 -B research/work-items/RE-009-node115-abci-history-record-entry/record.py --out work/abci-hre-fresh
python3 -m unittest tests/test_abci_history_record_entry_115.py
```

Open
----

- Callee bodies `0x3cdba10`, `0x3ceb5a0`, `0x4233cd0`.
- Semantic names of `Entry` and its fields.
