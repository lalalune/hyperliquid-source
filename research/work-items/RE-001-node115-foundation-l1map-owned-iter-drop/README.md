# RE-001 · Drop glue of the owning L1Map iterator over 56-byte rows (three #115 copies)

Foundation utilities [#3906](https://github.com/lalalune/hyperliquid-source/issues/3906), worker foundation-p05.
Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result

`probe/` (MIT; the workspace of [RE-001-i3917-bridge-retain-predicates](../RE-001-i3917-bridge-retain-predicates/)
with a new `ret/src/lib.rs`) defines the owning iterator of `L1Map`,
`enum Owned<K, V> { Small(vec_deque::IntoIter<(K, V)>), Large(btree_map::IntoIter<K, V>) }`, as in
[RE-001-node115-evm-pool-prune](../RE-001-node115-evm-pool-prune/prune.rs). With `K = [u64; 3]` and
`V = L1Map<u64, String>` its out-of-line `drop_in_place::<Owned<K, V>>` is 218 bytes and equals three
complete node #115 FDEs outside its relocation fields:

| #115 function | Bytes | Raw equal | Called from | Owner (owners.tsv) |
| --- | ---: | ---: | --- | --- |
| 0x29e94b0 | 218 | 186 | 0x29a9c93, 0x29a9d4c (in 0x29a6b90) | evm |
| 0x3cf7320 | 218 | 189 | 0x3bf92e0 (in 0x3bf6950) | foundation |
| 0x4355680 | 218 | 189 | 0x4344c9e (in 0x4344040) | evm |

3 new windows, 654 bytes, 564 raw equal. Two builds give the same body (`verify.py --build`, offline.log).

## What is and is not shown

* Observed in node #115: tag 2 at offset 0 selects the ring arm, whose `VecDeque` (capacity +8, buffer +0x10, head
  +0x18, length +0x20) is dropped as two slices of 0x38-byte rows by one out-of-line slice drop, then freed with
  `_rjem_sdallocx`; any other tag tail-calls the tree iterator drop.
* The row types are stand-ins. The three copies call different slice drops (0x24af750, 0x452d8d0, 0x4530ce0) and tree
  iterator drops (0x24812e0, 0x393bf20, 0x39403e0), so they are three instances with the same row layout. The slice
  drop 0x24af750 shows a 24-byte key and an `L1Map` value at +0x18 (capacity niche test). Our callees, built for the
  stand-in, differ from all six (census.json `callees`, `callee_equal: false`); they are not compared here.
* Two users of `Box<Rows>`, `Vec<Rows>`, `Option<Rows>` and a tuple keep the glue out of line. Dropping the iterator
  through a raw pointer or a by-value argument instead inlines it (232 and 264 bytes, other register use); that
  was tried in scratch builds and is not part of this packet.

## Check

`python3 verify.py` rechecks bodies.bin against node #115 (target digests, caller sites, masked compare, three
corrupted controls per window, shard equality). `--build` compiles `probe/` twice (rustc 1.95.0, opt-level 3,
overflow checks, 16 codegen units, thin LTO, CARGO_INCREMENTAL=0) and requires the committed census. Output: offline.log.
