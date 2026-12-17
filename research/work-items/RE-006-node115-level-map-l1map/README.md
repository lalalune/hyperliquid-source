# RE-006 node #115: the price-level map of a book side is an `L1Map<i64, Level>` (partial, localizes)

- Component: `orderbook` (RE-006). Status: partial identification packet. No bytes matched, no window
  registered, no gate change. Narrows `0x4dc42f0` from 13 to 8 structural diff lines (variant probe).
- Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Question: the matched ring-append twins (`0x5911890`/`0x5911b30`, `RE-006-node115-book-ring-append`,
  registered by `RE-006-node115-orderbook-ws-thinlto`) call a key-construction callee `0x4dc42f0`
  (970 B) and a lookup callee `0x4da5f90` (599 B) on the book half at `book + 0xa8 + side * 32`. The
  ws-thinlto harness models that map only at its call boundary. What are they?

## Reproduce

```bash
python3 research/work-items/RE-006-node115-level-map-l1map/check.py           # static, uses bodies.bin
python3 research/work-items/RE-006-node115-level-map-l1map/check.py --build   # cargo +1.95.0, rebuilds both probes
python3 research/work-items/RE-006-node115-level-map-l1map/check.py --diff variant 0x4dc42f0
python3 research/work-items/RE-006-node115-level-map-l1map/variants.py         # one-edit variants, cargo
python3 -m unittest tests.test_level_map_l1map_115 -v
(cd research/work-items/RE-006-node115-level-map-l1map && sha256sum -c MANIFEST.sha256)
```

`roots.rs` / `main.rs` (MIT) instantiate the foundation map `src/node115-base/src/l1_map.rs` with
`K = i64` and a 0x80-byte `Level` value, under the cargo setup of `RE-001-node115-foundation-map-helpers`
(rustc 1.95.0, `lto = "thin"`, `overflow-checks = true`, tikv-jemallocator 0.6.0; `Cargo.lock` here
pins the resolved graph; a fresh cache needs crates.io for `cc`). `check.py --build` keeps the
post-ThinLTO `L1Map::entry` and `Entry::or_default` bodies with the fewest structural diff lines and
writes them to `bodies.bin`. The default mode is static: it recomputes both diff counts from
`bodies.bin` and the authenticated target. "Exact" masks rip displacements and branch/call targets;
"structural" also masks register names and `rsp` offsets (helpers from
`RE-006-node115-link-cgu-a-twins/verify.py`). Raw output: `offline.log`.

## Observations (records.json, offline.log)

| Target | Size | Probe body | Size | Exact diff lines | Structural diff lines |
| --- | ---: | --- | ---: | ---: | ---: |
| `0x4dc42f0` | 970 | `L1Map<i64, Level>::entry` | 957 | 65 | 13 |
| `0x4da5f90` | 599 | `Entry<i64, Level>::or_default` | 524 | 82 | 36 |

Probe `variant/` (added 2026-12-17; `bodies-variant.bin`, `records-variant.json`) builds
`variant/mymap.rs`, a copy of `src/node115-base/src/l1_map.rs` lines 1-322 with one change:
`VacantEntry::Small` declares `key` before `idx` (the `diff` in `offline.log` shows only that move).
Same cargo setup except `edition = "2024"` (the copied module uses let-chains).

| Target | Size | Variant body | Size | Exact diff lines | Structural diff lines |
| --- | ---: | --- | ---: | ---: | ---: |
| `0x4dc42f0` | 970 | `L1Map<i64, Level>::entry` | 954 | 58 | 8 |
| `0x4da5f90` | 599 | `Entry<i64, Level>::or_default` | 568 | 84 | 84 |

- `0x4da5f90` builds a default value inline whose words are those of the probe `Level`: three `None`
  `Option<usize>` at `+0x00/+0x10/+0x20`, an empty `VecDeque` (cap 0, dangling ptr 8) at `+0x30`,
  an empty small-form `L1Map` (same `VecDeque` words) at `+0x50`, and zero words at `+0x70/+0x78`.
  The occupied paths return `node + idx * 0x80` (tree) or `ring + idx * 0x88 + 8` (sorted ring of
  `(i64, Level)` rows), the two `L1Map` storage forms.
- `0x4dc42f0` differs from the base probe `entry` in one place: after the small-form search the
  target has an extra arm `cmp rax, 1; jne` (`0x4dc44db`) that writes a four-word vacant entry with
  tag 0: `+0x08` = 0, `+0x10` = map (`r15`), `+0x18` = key (`r14`, the register the tree descent
  compares with the node keys at `+0x590`), `+0x20` = idx (`rdx`). (An earlier revision of this
  README listed the words as `{0, map, idx, key}`; the key/idx order there was wrong.) The base
  probe stores idx at `+0x18` and key at `+0x20`, shares the `{0, map, idx}` stores with the
  occupied arm, and so has no separate vacant block.
- With key before idx (variant), `entry` is 8 structural lines off. The whole remaining diff
  (`--diff variant 0x4dc42f0` in `offline.log`) is: the variant hoists the two common stores
  `[rbx+8] = 0; [rbx+0x10] = map` above `cmp rax, 1` where the target repeats them in both arms (6
  lines), and one loop-alignment `nop` has a different length (2 lines).
- `or_default` gets worse under the variant (36 to 84 structural, 82 to 84 exact). The variant
  reads the same vacant words as the target (`r14 = [rdi+0x20]`, `movups [rdi+0x20]`) but places the
  occupied small-form arm as the fall-through and the occupied tree arm out of line, where the target
  falls through to the tree arm (`test rax, rax; je`), and it hoists the `[rdi+8]` load above the
  tag test. Most added lines are this block reordering. The rest of the
  body (tree descent over 11 keys at node `+0x590`, edges at `+0x5e8`) is the same up to registers.

## Inferences

- The book-side level map is the foundation `L1Map` with `i64` price keys and 0x80-byte `Level`
  values; the level priority index at `Level + 0x50` is itself an `L1Map` (32 B small form), which
  agrees with the `0x8000000000000000` sentinel test the ws-thinlto harness records for `0x4de02d0`.
  The ws-thinlto harness `Level` (`PriorityMap` enum of `Vec`/`Box<BTreeMap>` plus a pad word) has the
  same size but a different priority-map shape.
- The vacant small entry of the #115 `L1Map` most likely declares its key before its index
  (the store order at `0x4dc44e1..0x4dc44f1` and the 13 to 8 drop). This is a source change to the
  foundation-owned `l1_map.rs`; this packet keeps it in `variant/` and does not edit `src/`.
- The remaining gap is in the `L1Map` small-form search/entry source, which is shared with the
  foundation component, not in orderbook code.

## Unknowns

- Why the target does not hoist the common stores in `entry` or the `[rdi+8]` load in
  `or_default`, and why its `or_default` falls through to the tree arm. Unchanged by: swapping
  the `Ok`/`Err` or btree match arms, `unwrap` for `expect`, declaring `OccupiedEntry::Large`
  first, swapping the `or_default` arms, `insert` for `insert_entry(..).into_mut()`, `map[idx]` for
  `get_mut(idx).expect(..)`, and `codegen-units = 256` for the probe package: each of these
  one-edit variants of `variant/` (`variants.py`, output in `offline.log`) gives the same 8 / 84
  structural lines. Testing `rows.len() >= ENTRY_LIMIT` before `position.is_err()`
  (`cond_order`) makes `entry` 970 B, the target size, but 18 structural lines off (worse).
- The other ring-append callees `0x4dce580` (554 B), `0x4e188f0` (431 B) and `0x4dbe910` (1,215 B):
  in an exploratory scan (not logged here) no probe priority-map `entry`/`insert`/`remove` body for
  `PriorityKey {priority: u32, oid: u64}` came close; they stay unidentified.
