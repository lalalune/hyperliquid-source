# RE-002 (#11390) - FxHashMap lock-map rehash closure

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result

The complete `.eh_frame` FDE 0x155ba60 (399 bytes, no relocations) is
byte-equal to the hasher closure of hashbrown 0.14.5
`RawTable::reserve_rehash` for a `hashbrown::HashMap<(&str, u32), [u64; 8],
rustc_hash::FxBuildHasher>`, built with rustc 1.95.0 (ThinLTO, 16 codegen
units), rustc-hash 2.0.0 and hashbrown without default features. The closure
hashes the string with the rustc-hash byte hasher (the foldhash-derived seeds
0x243f6a8885a308d3, 0x13198a2e03707344, 0xa4093822299f31d0), adds the
0xff terminator and the u32, and finishes with `rotate_left(20)`.
`census.py` also checks that #115 takes this address at 0x155ac38, inside
`reserve_rehash` 0x155abb0, which passes it to `rehash_in_place` 0x1542df0
(registered as hashbrown 0.12.3/0.14.5).

## Observations, inferences, unknowns

- Observed: the bucket is 88 bytes, the key is a string slice (pointer,
  length) at +0 and a u32 at +0x10; the hasher is never read (a zero-size
  `FxBuildHasher`). `rehash_in_place` stays out of line only when the hashbrown
  `inline-more` feature is off (`offline.log`).
- Inferred: the map belongs to the first-party lock-order tracker around
  0x15516f0..0x15527d0 (`Remove lock name and all incident ordering edges`,
  `LockLocation`, `LockOrderWitness`). Following the neighbouring hashbrown
  windows, it is registered as `foundation` with the `vendored-crates` tag.
  Only the key layout and bucket size reach this closure; `[u64; 8]` stands in
  for the 64-byte value.
- Unknown: 0x1554dc0 (807 bytes) is `HashMap::entry` for a different map of the
  same kind (80-byte buckets) and is not reproduced here.

## Reproduce

    build.sh A; build.sh B       (two clean output directories)
    python3 census.py --write A B
    python3 census.py
    python3 tools/run_tests.py --only tests/test_fx_lock_rehash_115.py
