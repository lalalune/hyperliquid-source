# RE-001 · Whole L1Map::retain that clears per-user amounts (three #115 copies)

Foundation utilities [#3906](https://github.com/lalalune/hyperliquid-source/issues/3906), worker foundation-p05.
Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result

`probe/` (MIT) is the probe of [RE-001-i3917-bridge-retain-predicates](../RE-001-i3917-bridge-retain-predicates/) with one
change: `reset_amounts` takes `L1Map<[u8; 20], Counter>` instead of `L1Map<[u64; 3], Counter>`. Its compiled
`reset_amounts` (the inlined `L1Map::retain` with the predicate `v.amount = 0; v.open != 0`) is 1,334 bytes and equals
three complete #115 FDEs outside its relocation fields:

| #115 function | Bytes | Raw equal | Called from |
| --- | ---: | ---: | --- |
| 0x2dceaf0 | 1,334 | 1,306 | 0x2be24ae (in 0x2bdf8f0) |
| 0x4de0910 | 1,334 | 1,311 | 0x54b92b7 (in 0x54b66b0) |
| 0x4de2e00 | 1,334 | 1,311 | 0x54acb43 (in 0x54a9c70) |

3 new windows, 4,002 bytes, 3,928 raw equal. The relocation fields are not compared with linked output: the census
records the destination each #115 field reaches and compares our compiled callee with it.

* Equal callees (complete FDE length and bytes outside their own relocation fields): the deque arm `VecDeque::retain_mut`
  (0x24c0ee0, 0x57f0120), `Vec::from_iter` (0x2349930, 0x5b83b50) and `remove_kv_tracking` (0x1d5f150, 0x4d326f0).
* Differing callee: `btree::map::IntoIter::dying_next` (0x24432e0, 0x51dcf80, both already registered from other
  packets). Ours has the same length but another block order (recorded as `callee_equal: false`).
* `_Unwind_Resume` is external.

## What decided the shape

The deque row is 48 bytes for both key types, which is why the bridge packet already matched the deque arm with a
`[u64; 3]` key. The tree arm reads the node layout: #115 keeps values at +8 (24-byte stride), the parent index at
0x1ec, the length at 0x1ee and the first edge at 0x1f0. With 11 entries that fixes key plus value at 44 bytes with
the value first, so the key is 20 bytes with alignment 1 (`[u8; 20]`, an address). The `[u64; 3]` build differs in
89 bytes outside relocations in each copy (`verify.py --control`, offline.log), all of them node offsets
(0x220 against 0x1f0 and so on).

## Ownership

The three callers are exchange functions (owners.tsv: lead `component:exchange`, rule callers-first-party for all
three), so the windows are filed under `exchange`. The map is the foundation `L1Map` (`src/node115-base/src/l1_map.rs`);
the predicate belongs to the caller. Field and type names are inferred; only layouts and code are evidence. The three
copies have the same compiled body and are told apart only by callers and callee addresses.

## Check

`python3 verify.py` rechecks the committed body against #115 (target digests, masked compare, three corrupted
controls per window, shard equality). `--build` compiles `probe/` twice (rustc 1.95.0, opt-level 3, overflow
checks, 16 codegen units, thin LTO, CARGO_INCREMENTAL=0) and requires the committed census; `--control` builds the
unmodified bridge probe and requires it to differ. Output: offline.log.
