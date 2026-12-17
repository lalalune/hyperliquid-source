# RE-001 · Stable sorts over five recovered key orders (#3929)

Linux x86-64 hl-node 115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: which element layouts and key orders do the uncompared instances of `core::slice::sort` at
0x3de0000-0x5410000 use, and does rustc 1.95.0 reproduce the functions from them?

## Result

<!-- numbers: census.py verify -->
36 complete functions, 54,262 bytes, match outside their 294 relocation fields. 53,110 bytes are equal before
relocation. Every relocation field was resolved in the target and leads to the same thing as in the build: an
import of the same name, equal data, an equal switch table, or a function whose body is equal outside its own
relocation fields. They are registered in `research/byte-windows/dep-rust-core-p06-stable-sorts.json` as
`rust-core` dependency code. No gate changes.

| Elements | Size | Order read from the target | Windows |
| --- | ---: | --- | ---: |
| rows keyed by a settlement-chain event id | 136 | block, transaction, kind (byte), index, 32-byte hash | 3 |
| transfer admission keys | 16 | derived order of the enum in `src/action-dispatch/src/checks.rs` | 4 |
| string-keyed rows | 88 | string at 0, then the word at 0x20 | 8 |
| rows keyed by a 256-bit integer | 64 | `ruint` 1.20.0 `Ord` | 12 |
| (float, address) rows | 32 | float bit key, then 20 bytes | 4 |
| (float, word) rows | 16 | float bit key, then the word | 5 |

## Observations

* The float key is the IEEE 754 bit pattern with the sign bit set for positive values and all bits inverted for
  negative ones (0x3e0dec0 + 0x570, 0x4359940 + 0x8d).
* `ruint` 1.17.2 and 1.18.0 compare limb by limb and 1.21.1 tests the borrow first. The target subtracts, then
  tests the difference for zero before the borrow. That is the order of statements in 1.20.0, which was built here.
* `merge` is inlined into `drift::sort` while `quicksort` stays a call through the GOT. rustc 1.95.0 does this only
  for some splits into codegen units, so `build.sh` sweeps the unit count and adds unrelated sorts (`--cfg companion`).
  The probe types and functions are the same in every build.
* The string-keyed and 256-bit families each occur in two compilations of the target. The copies from 0x4e62cd0 on
  do not reload the comparator argument after `median3_rec`.

## Inferences and limits

* Field names are ours. Only the event-id and admission-key types come from other packets
  (RE-008-alt-bridge-records, RE-010-node115-transfer-handlers).
* Payload fields that no comparison reads are unknown. The string-keyed rows have the small-sort limit of types
  without `Freeze`. The `Cell` in the stand-in only reproduces that property.
* Callee equality is one level deep: relocation fields inside a callee are not followed.
* 0x3ebafe0 and 0x3e0dec0 also have equal bytes outside relocations, but this build does not produce the quicksorts
  they call (1,910 and 2,458 bytes). They are left out (`offline.log`).

## Replay from the repository root

```sh
p=research/work-items/RE-001-i3929-rust-core-p06-stable-sorts
bash $p/build.sh work/p06-sorts
python3 $p/census.py rebuild work/p06-sorts/u*
python3 $p/census.py self-test
python3 -m unittest tests/test_rust_core_p06_stable_sorts_115.py
```

The build needs rustc 1.95.0 and the `ruint` 1.20.0 crate from crates.io (digest in `harness/Cargo.lock`).
`match/` holds the object matcher. No captured binary is executed.
