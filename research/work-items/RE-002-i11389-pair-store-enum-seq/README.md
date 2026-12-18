# RE-002 (11389): pretty collect_seq over a pair store whose value holds an enum

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are unrebased ELF VAs.
Part of issue 11389 (vendored crates and serde). Status: partial; no gate changes.

## Result

One complete #115 FDE, 0x2580160 (2,814 B, 2,649 B raw-equal), is equal to the rustc 1.95.0 body of
`serde_core::ser::Serializer::collect_seq` for `serde_json::Serializer<&mut Vec<u8>, PrettyFormatter>` outside
relocation fields. Each relocation is checked by destination (`census.json`). Dependency tag
`vendored-crates:serde_core`.

## Observations

- The body iterates a tree-or-deque pair store (`reeMap iterator call, or two deque slices with 40-byte pairs) and
  writes each pair as `[key, [u64, enum]]`.
- The key is a 20-byte value written by `impl_serde::serialize::serialize_raw` (0x2630fd0, equal outside relocations).
- The u64 goes through itoa 1.0.11 `write` (0x25fba40, equal outside relocations).
- The enum is written out of line by 0x29ac350. Its body equals our derived `Serialize` of a two-variant unit enum
  outside relocations, and its two strings are `treasury` and `technical` (`census.py --names`, logged).
- The caller is the pretty `SerializeMap::serialize_entry` at 0x25aed60.

## Related, not matched

- 0x45f70d0 and 0x5042f80 (2,846 B each) are the same writer with the enum writer inlined (they load the same two
  strings). Our builds keep the enum writer out of line in every crate tried (crate-local enum, enum from another
  crate, crates a, b and c). Not registered.

## Method

`harness/` is crate c of `RE-002-i3929-pair-store-json-seq` (same profile and stand-in types) plus one pair,
`run_pair::<H160, (u64, Role)>()`, with `Role` (variants renamed `technical`, `treasury`) in the separate crate
`hl_i11389_role`. `census.py` reuses that census: every uncompared FDE of the same length is compared with each
rebuilt `collect_seq` body outside relocation fields, then each relocation is resolved and checked.

## Not established

- The Rust names of the key, the enum and the store. `H160` and `Role` are our names.

## Reproduce

```sh
python3 research/work-items/RE-002-i11389-pair-store-enum-seq/census.py --verify
python3 research/work-items/RE-002-i11389-pair-store-enum-seq/census.py --names
CARGO_TARGET_DIR=$TMPDIR/psenum python3 research/work-items/RE-002-i11389-pair-store-enum-seq/census.py --verify --rebuild
python3 tools/run_tests.py --only test_i11389_pair_store_enum_seq_115.py
```
