# RE-001 · Drop glue of a struct of two L1Maps and an address set (354 B, three #115 copies)

Foundation utilities [#3906](https://github.com/lalalune/hyperliquid-source/issues/3906), worker foundation-p05.
Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison only; neither the node nor the probe was run.

## Result

[probe/main.rs](probe/main.rs) (MIT; jemalloc shim and `keep!` macro from
[RE-002-node115-rust-core-l1map-struct-drops](../RE-002-node115-rust-core-l1map-struct-drops/probe/main.rs))
defines, with `L<K, V> = Result<VecDeque<(K, V)>, BTreeMap<K, V>>` as the L1Map stand-in,

    pub struct R56 { m: L<u64, [u64; 3]>, t: BTreeSet<[u8; 20]> }
    #[repr(C)] pub struct S354 { a: L<u64, R56>, x: u64, b: L<u64, BTreeSet<[u8; 20]>>, y: [u64; 5], c: BTreeSet<[u8; 20]> }

Its `drop_in_place::<S354>` (rustc 1.95.0, opt-level 3, overflow checks, 16 codegen units, thin LTO) is 354 bytes
and equals three complete node #115 FDEs outside its relocation fields:

| #115 function | Bytes | Raw equal | Call sites | Owner |
| --- | ---: | ---: | ---: | --- |
| 0x2abb930 | 354 | 302 | 10 | node-runtime (callers in 0x2a95520, 0x2a97d80, 0x2aa1170, 0x2af0660, 0x2af45f0) |
| 0x2c9f120 | 354 | 302 | 11 | node-runtime (callers in 0x2c83b40, 0x2c86020, 0x2c8d400, 0x2cbbbe0, 0x2cbfd10, 0x2cc1120) |
| 0x2dfe240 | 354 | 303 | 4 | consensus (callers in 0x2dd8f00, 0x2e1b6b0 = node/src/consensus/state.rs) |

3 new windows, 1,062 bytes, 907 raw equal. Two builds give the same body (`verify.py --build`, offline.log).
The owners follow owners.tsv.gz for the callers; the type itself is not named in the binary.

## What is and is not shown

* Observed: field 0 is a 32-byte value whose first word is a `VecDeque` capacity with niche `i64::MIN`
  (tree arm: out-of-line `BTreeMap::drop` 0x2472e20; ring arm: out-of-line `VecDeque::drop` 0x24fc0c0, then
  `_rjem_sdallocx(cap << 6)`, so 64-byte rows). Field 0x28 is the same with 32-byte rows (0x24fe1b0) and an
  out-of-line `drop_in_place::<BTreeMap>` (0x247ade0). The `BTreeMap` at 0x70 is dropped by an inlined
  `IntoIter` loop over `dying_next` 0x2447f90 with no per-entry drop. 0x20..0x28 and 0x48..0x70 are never read.
* Row contents come from the callees: the 32-byte row drop 0x24fe1b0 runs a tree drop at row +8 with the same
  `dying_next` 0x2447f90; the 64-byte row slice drop 0x24aa940 drops an L1Map of 32-byte Copy rows at +8 and a
  tree at +0x28. The `dying_next` leaf has `parent_idx` at 0xe4 and `len` at 0xe6, so key plus value is 20 bytes:
  `BTreeSet<[u8; 20]>` fits (an address set is the likely meaning, not proven).
* The types are layout stand-ins; field order is pinned with `repr(C)`. The callee bodies built from them are
  not claimed: 0x24fc0c0 and 0x246e3a0 compile equal, the others differ in block layout or inlining
  (census.json `callees`).
* Build device: no other consumer of `btree_map::IntoIter<u64, BTreeSet<_>>` may exist in the crate. With a
  never-inlined `into_iter().collect()` of that map (scratch build, offline.log), its `IntoIter::drop` stays
  out of line, `drop_in_place::<BTreeMap>` gets small and is inlined into the struct glue (434 bytes, 305 masked
  differences). With 1 codegen unit the glue is 708 bytes.

## Check

`python3 verify.py` rechecks bodies.bin against node #115 (target digests, caller sites, masked compare, three
corrupted controls per window, shard equality). `--build` compiles `probe/main.rs` twice and requires the committed
census. Output: offline.log.
