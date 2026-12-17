RE-009 · ABCI history record helper (`0x420b900`)
==================================================

- **Target binary**: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Component**: `abci`, issue #3923. Called once, from the state restore window `0x3c12800` at `0x3c12946` with `r12 + 0xed8` (see `RE-009-i3923-state-restore-height-verify`).
- **Result**: partial identity progress. One first-party function body is relocation-qualified: `0x420b900..0x420b9be` (190 B body inside the 192 B FDE; the last 2 bytes are `int3` padding), 162/162 non-relocation bytes equal, 7 relocation fields whose destinations are read back from the ELF. No acceptance gate changes.

| Function | #115 range | Body bytes | Equal non-relocation bytes | Relocation fields |
| --- | --- | ---: | ---: | ---: |
| `Tracker::record` (local name) | `0x420b900..0x420b9be` | 190 | 162 / 162 | 7 |

The earlier packet `RE-009-node115-snapshot-materialization-drain` checked the same body bytes against the ELF but registered no window and had no rebuild. Before this packet the registry had no window overlapping `0x420b900..0x420b9be` (`offline.log`).

Observations (from the ELF)
---------------------------

1. If word `+0x40` is zero, the function writes `0` to stack words 0 and 0x10. Otherwise it requires a nonzero `+0x30` (else `core::option::unwrap_failed`, GOT `0x64df830 -> 0x1680c10`, `Location` `0x646f278` = `library/alloc/src/collections/btree/map.rs:306:46`) and calls `0x3926e50(out, [+0x30], [+0x38])`. That callee is already registered as `node115-coll-w12-3926e50`. This is the inlined `BTreeMap::clone` with its `clone_subtree` call.
2. It calls `0x3ce1720(out, self, h, &cloned)` and, on a nonzero tag word, calls `0x392ea10` on `out + 8`.
3. While `[self + 0x18] > [self + 0x48]` (unsigned), it calls `0x3ceb040(out, self)` and, on a nonzero tag word, calls `0x392ea10` on `out + 0x10`.
4. `0x392ea10` (already registered `node115-rsc-392ea10`) walks B-tree nodes with leaf size `0xe8` and reads the length at `+0xe6`. `0x3ceb040` reads the self word `+0` as a `Vec`/`VecDeque` capacity niche (`i64::MIN`). It either pops a 32-byte element from a ring buffer (`+0x08` ptr, `+0x10` head, `+0x18` len) or descends a B-tree whose internal edges are at `+0x170`. `0x3ce1720` makes the same niche test and compares length against `0x20`.

Inferences (supported by the rebuild, not proven by it)
-------------------------------------------------------

- `self + 0x00..0x20` is a two-variant enum: a `VecDeque<(u64, V)>`, or a `BTreeMap<u64, V>` whose `root, height, len` sit at `+0x08..0x20` in the niche variant. `V = BTreeSet<[u8; 20]>`: the leaf size `0xe8 = 8 + 11*20 + 2 + 2` fits a 20-byte key with a unit value, and so does a 0x170-byte `u64 -> V` leaf.
- `self + 0x30..0x48` is the current `BTreeSet<[u8; 20]>` and `self + 0x48` is a retention bound. The caller writes the height to `self + 0x20` before the call.
- The body is `history.insert(h, current.clone()); while history.len() > max { history.pop_first(); }`.
- The names `History`, `Tracker`, `record`, `insert`, `pop_first` and `Addr` are local. The callee bodies at `0x3ce1720` (1059 B) and `0x3ceb040` (686 B) stay **open**. The probe versions are stand-ins that have the right signature but are not claimed to match.

Rebuild
-------

`probe/src/main.rs` is compiled with `rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes --crate-type=bin -Ccodegen-units=16` and no dependencies. A bin crate is needed because an rlib reaches out-of-CGU callees through the GOT.

Negative controls (in `offline.log` and `compiled.json`):

- `-Ccodegen-units=1`: the body grows to 1442 B because the callees get inlined. Rejected.
- `History::insert`/`pop_first` without `#[inline(never)]` at 16 CGUs: 1293 B. Rejected. In #115 these callees are separate functions, so the probe has to keep them out of line.
- One opcode byte flipped: rejected by `byte_progress.compare`. One relocation displacement changed: detected by the destination readback.

Reproduce
---------

```
python3 -B research/work-items/RE-009-node115-abci-history-record/record.py --out work/abci-hist-fresh
python3 -m unittest tests/test_abci_history_record_115.py
```

Open
----

- Callee bodies `0x3ce1720` (insert) and `0x3ceb040` (pop_first) of the hybrid history map.
- The semantic name of the `+0xed8` subobject and of the 20-byte key type.
