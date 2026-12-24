# RE-005 #3912 · MessagePack reader of the insertion-ordered fee user-state map

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses.

## Observations

1 complete function, 1,102 bytes, 1,016 raw-equal, from 1 compiled body. All bytes outside the 21 recorded relocated
fields are equal, and every relocated field reaches a destination consistent with its symbol. The census and operand
check are those of RE-005-node115-serialization-keyed-map-visitors, including its thread-local check
(`gottpoff-ie-le`, the std `RandomState` keys only). The extent is an `.eh_frame` FDE.

| Start | Bytes | Raw-equal | Harness instance |
| --- | ---: | ---: | --- |
| 0x4ee2880 | 1,102 | 1,016 | `Pairs<User, FeeUserState, RandomState>::visit_seq::<rmp_serde SeqAccess>` |

* It is `visit_seq` of the visitor that reads an `IndexMap<K, V, RandomState>` from a sequence of pairs and rejects a
  repeated key (`duplicate key`), through rmp-serde `SeqAccess`. Its callees are the registered `any_inner` pair
  reader 0x4aae500 and `insert_full` 0x4ef16f0 (User and FeeUserState models), and the value drop 0x4e50ce0.
* RE-005-node115-seqmap-cautious-readers listed it as open: the pair is 248 bytes in #115 and was 264 in that harness.
  The fix is the fee-state model of RE-004-node115-fee-state-visitors (registered fees-p01 rows for 0x1810b60 and
  0x2f95c80): `FeeRateMap { rates: [f64; 4] }` with `Default`, `FeeTrial { b: FeeRateMap, n: FeeRateMap, e: Date }`
  and `UserFeeState { r: FeeRateMap, b, t: Option<FeeTrial>, s }`. Plain `FeeRateMap` fields instead of
  `Option<FeeRateMap>` shrink the pair and move the end-of-sequence niche from tag 3 to tag 2, as in #115.
* `fee.patch` is `both.patch` of the cautious-readers packet plus that fee model, plus two changes that only move
  code between units: the single-u64 `OrderId` hasher of RE-006-slot-insert-4eeed90 for `FastSeqMap` (as
  RE-001-node115-l1-oid-pairs does), and indexmap 2.10.0. With the fee model alone the reader came out 4 bytes longer.
  That build was not kept, so the number is not evidence here.
* The extent was unregistered on origin/main (e82a97733a) when the census ran.

## Not closed (negatives.log)

* 0x4ee2410 (1,127 B), the byte-sequence (`SeqDeserializer`) twin of the same reader. The rebuild has the same length.
  Only the preallocation-hint sequence differs: #115 selects zero for a null slice before the 1 MiB limit (`cmove` then
  `cmp`), and this build limits first. The cautious-readers packet fixed that order in its 8-unit build. Here the
  8-unit build (`m8f`) adds the 30-byte key copy back.
* 0x4ed9090 and 0x4edcf20 (`Oid` keys): even with the OrderId hasher, the harness inlines `IndexMap::insert_full`
  (29 B) and hashes in the reader. #115 calls the 939/940-byte `insert_full` that hashes inside. Not logged here.
* 0x5973d20 (1,349 B, `L1Map` rows reader of `User` to `EvmUserState`): the same length in this build at 0.998
  similarity. Only the register allocation of eight byte stores differs. Not registered, not logged here.

## Reproduce

From the repository root, rustc 1.95.0, pyelftools 0.33, capstone, binutils, patch. Static only; no captured or
compiled program is run. The build takes about 4 minutes.

```sh
p=research/work-items/RE-005-i3912-seqmap-fee-readers
(cd $p && sha256sum -c MANIFEST.sha256)
bash $p/build.sh work/fr
python3 -B $p/census.py --verify work/fr | cmp - $p/offline.log
python3 -B $p/neg.py work/fr/fee7
python3 tools/run_tests.py --only tests/test_seqmap_fee_readers_115.py
```

## Limits

* Equal code does not identify the key and value types. The record column names the harness instance whose layout
  gives these bytes, not a finding about the node type names.
* Component `foundation` follows the sibling packets of this map reader family.
* No gate changes.
