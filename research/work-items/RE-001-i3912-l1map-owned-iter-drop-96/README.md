# RE-001 · Drop glue of the owning L1Map iterator over 96-byte rows (0x2931d00)

Issue [#3912](https://github.com/lalalune/hyperliquid-source/issues/3912), worker action-wire-p02 (allocated on the
action-wire p02 list; the code is L1Map iterator drop glue, owner from owners.tsv: node-runtime, single caller 0x28ae20a).
Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

## Result

src/bin/owned96.rs (MIT) is the l1map_operations_string bin of
[RE-001-node115-alt-l1map-ops](../RE-001-node115-alt-l1map-ops/README.md) (same L1Map, layouts.rs, lock and
profile: O3, thin LTO, 16 codegen units, overflow checks, jemalloc) plus the owning iterator of
[RE-001-node115-foundation-l1map-owned-iter-drop](../RE-001-node115-foundation-l1map-owned-iter-drop/README.md),
enum Owned<K, V> { Small(vec_deque::IntoIter<(K, V)>), Large(btree_map::IntoIter<K, V>) }, with
K = String, V = (String, String, String). Its out-of-line drop_in_place::<Owned<K, V>> is 242 bytes and equals
the complete #115 FDE 0x2931d00..0x2931df2 outside its relocation fields:

| #115 function | Bytes | Raw equal | Called from | Owner (owners.tsv) |
| --- | ---: | ---: | --- | --- |
| 0x2931d00 | 242 | 210 | 0x28ae20a (in 0x28ad910) | node-runtime |

Not registered: the extent was registered first, from compiled source, by
[RE-009-node115-abci-owned-iterator-drop](../RE-009-node115-abci-owned-iterator-drop/README.md) (withdrawn.json).
This packet is an independent second reproduction, 242 bytes, 210 raw equal. Two clean builds give the same body (verify.py --build, offline.log).

## What is and is not shown

* Observed in #115: tag 2 at offset 0 selects the ring arm. Its VecDeque (capacity +8, buffer +0x10, head +0x18,
  length +0x20) is dropped as two slices of 0x60-byte rows by the out-of-line slice drop 0x24b2fa0 (with a landing pad
  that drops the second slice when the first unwinds). The capacity is reloaded from memory after the slice drops, then
  the buffer is freed with _rjem_sdallocx. Any other tag tail-calls the tree iterator drop 0x2480960.
* The row types are stand-ins. 0x24b2fa0 is registered as the slice drop of a 0x60-byte row with an L1Map inside
  (RE-001-i11390-p03-l70-slice-drop), so the real row is not (String, (String, String, String)). Our callees, built for
  the stand-in, differ from 0x2480960 and 0x24b2fa0 (census.json callees, callee_equal false) and are not compared.
* Negative results (scratch builds, not committed): the 56-byte packet's cdylib probe with a 96-byte row
  (Owned<u64, S3<Option<u64>, W<5>, L70>> from the l70 slice-drop harness, or (String, (String, String, String)))
  gives 230 bytes: the capacity stays in a register across the slice drops. A minimal bin with jemalloc and only
  Owned inlines the slice drop (1,291 bytes). drop_in_place::<L1<u64, ..>> of the same row gives 309 bytes (the
  shape of the neighbour 0x2931ab0). Only the alt-l1map-ops context reproduced the reload.

## Check

python3 verify.py rechecks bodies.bin against #115 (target digest, caller site, masked compare, three corrupted
controls, shard equality). --build compiles the probe twice (rustc 1.95.0, --release --locked --offline,
-Csymbol-mangling-version=v0 -Csave-temps, CARGO_INCREMENTAL=0) and requires the committed census. Output: offline.log.
tests/test_l1map_owned_iter_drop_96_115.py runs the offline checks.
