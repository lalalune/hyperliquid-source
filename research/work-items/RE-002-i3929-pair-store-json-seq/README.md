# RE-002-i3929-pair-store-json-seq

- **Issue**: #3929. **Target**: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Question**: which `serde_core` `Serializer::collect_seq` bodies of #115 come from writing a pair store as a pretty JSON list of `[key, value]`?
- **Build**: rustc 1.95.0 (59807616e), release, thin LTO, overflow checks, crates pinned in `harness/Cargo.lock` (serde 1.0.229, serde_json 1.0.154, itoa 1.0.11, impl-serde 0.4.0).

## Result

87 complete FDEs without an earlier window match outside relocation operands: 169,396 bytes, 160,791 of them raw-equal, from 38 compiled bodies. They count as dependency `vendored-crates:serde_core`, not as first-party code, and no gate changes.

## Observations

- The iterator argument has two forms. Tag 2 is a deque (two slices); otherwise it is a `BTreeMap` iterator. Every item is written as a two-element array.
- Every window reaches the serde_json source locations `ser.rs:1979` and `ser.rs:1989` of the node build.
- The harness also compares each library callee with the function #115 calls at the same place. Of 334 (callee, destination) rows, 96 are equal outside relocations, 0 have the same length and different bytes, and 92 differ in length. The last group is mostly `RawVecInner::do_reserve_and_handle`. The other 146 rows call key, value or tree-iterator stand-ins and were not compared.

## What made the code agree (inferred from the rebuilds)

- `u64` keys match when they are derived newtypes: the callee is `serialize_newtype_struct` or `serialize_u64` after argument promotion.
- Wrapper `serialize` methods must not be `#[inline]`. Bare `bool`, `u8` and integer values match only as plain primitives.
- `itoa` stays out of line only in crates that also use the compact formatter (`compact.rs`).

## Limits

- Key and value types are stand-ins with the right layout. Real type names, and the bodies of the key and value serializers, are not established here.
- One compiled body is used for several #115 copies with different callees. The destinations are listed in `census.json`, not proven.
- The rebuilt `i64` writer differs in length from the function #115 calls at `0x46ef580`, `0x50fc010`. Whether those values are signed is open.

## Replay

```sh
python3 research/work-items/RE-002-i3929-pair-store-json-seq/census.py --verify
python3 research/work-items/RE-002-i3929-pair-store-json-seq/census.py --verify --rebuild   # x86-64 Linux host, about 3 minutes
python3 tools/run_tests.py --only test_pair_store_json_seq_115.py
```
