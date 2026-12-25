# RE-001 (#11390) - BTreeSet<[u8; 20]>::retain ExtractIfInner::next with an L1Map contains_key predicate

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result

Three complete `.eh_frame` FDEs (3 x 756 = 2,268 bytes) are equal to one compiled rustc 1.95.0 function outside relocation
fields: `alloc::collections::btree::map::ExtractIfInner<[u8; 20], SetValZST>::next`, instantiated by `BTreeSet::retain` with
the predicate `|k| map.contains_key(k)` where `map: &L1Map<[u8; 20], [u64; 4]>`. 2,235 bytes are raw-equal; the other 33 lie
in the three relocation fields of each body (`offline.log`). The body is compiled from `harness/src/lib.rs`; no field value
was filled from #115.

| #115 | bytes | caller (registered BTreeSet::retain) | deque search | remove_kv_tracking |
|---|---:|---|---|---|
| 0x24516c0 | 756 | 0x2317070 | 0x24c6070 | 0x1d5e9a0 |
| 0x51ea850 | 756 | 0x5428e40 | 0x57f7ec0 | 0x4d30700 |
| 0x51eacf0 | 756 | 0x5428d10 | 0x57f7ec0 | 0x4d30700 |

All three windows are new (no window on main or in open PRs covered these extents on 2026-12-23). The two copies reuse the
one compiled body; `verify.py` checks that each copy's relocation fields reach its own caller and its own callee copies and
that all three reach the same `memcmp` GOT slot 0x64dfb50.

The same build also reproduces, with 0 non-relocation differences, seven node functions that main already registers. They
are logged as `support` lines and are not claimed here: the retain copies 0x2317070, 0x5428e40, 0x5428d10 (296 B), the deque
searches 0x24c6070 and 0x57f7ec0 (455 B; on main from a peer-relocation placement, here compiled from
`L1Map::contains_key`) and remove_kv_tracking 0x1d5e9a0 and 0x4d30700 (651 B).

## Observations, inferences, unknowns

- Observed: the function walks a set leaf of 0xe8 bytes (20-byte keys from +8, `len` at +0xe6) and returns
  `Option<[u8; 20]>` (tag byte, then 20 bytes). For each key it reads a pointer to a map. If the map's first word is
  `i64::MIN` it searches a B-tree in place (root at +8, height at +0x10, leaf keys at +0x168, `len` at +0x246, edges at
  +0x248, so 32-byte values); otherwise it calls a 455-byte `VecDeque<([u8; 20], 32-byte)>::binary_search_by` and extracts
  the key when the search fails. Extraction calls remove_kv_tracking.
- Inferred: the map is the node's `L1Map` (`Small(VecDeque<(K, V)>)` / `Large(BTreeMap<K, V>)`, the stand-in in
  `RE-001-node115-alt-l1map-rows/src/l1_map.rs`, copied here as `harness/src/l1_map.rs`). This packet adds
  `contains_key` (deque: `binary_search_by(..).is_ok()`, tree: `BTreeMap::contains_key`). The closure captures `&L1Map`
  itself; capturing `&&L1Map` adds one load (772 bytes, measured while building the harness, not logged).
- Build device, not a claim about the node: `ex_btree` copies the BTree probe of
  `RE-002-node115-rust-vendor-wave7-census` (many tree operations on the same key type) so that `retain`, `next` and
  `remove_kv_tracking` stay separate functions. With only a two-line `retain` caller everything is inlined into one
  1,721-byte function (measured while building the harness, not logged). In the node, retain's caller 0x28cd7a0 is 45,860
  bytes (owners.tsv lead: dex-registry).
- Unknown: the real key and value types (20 bytes, align 1; 32 bytes, align 8), and which component owns the set. The
  windows are generic `alloc` code; they are tagged component `foundation`, dependency `rust-alloc`, like the registered
  retain copies, and are not first-party credit.

## Reproduce

    python3 verify.py            replay against node #115 (no compiler)
    python3 verify.py --build    rebuild harness/ (rustc 1.95.0, cargo --offline --locked) and compare
    python3 verify.py --write    rebuild and rewrite rebuilt.hex, records.json, offline.log
    python3 register.py          write research/byte-windows/dep-rust-alloc-l1map-set-retain.json and pin digests

Crates come from vendored copies in this repository. Nothing from the node is executed. Source is MIT.
