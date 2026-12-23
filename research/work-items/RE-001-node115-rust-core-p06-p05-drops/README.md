# RE-001 node #115: twelve drop-glue functions of rust-core part 6 rebuilt with the vendored-p05 JSON harness (#11390)

Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis and compilation only; neither the node nor the harness binary is executed.

## Result

Twelve complete `.eh_frame` functions of #115 from the rust-core-p06 part list (`scope.tsv`), 3,235 bytes, 2,926 of them
raw-equal, equal post-ThinLTO bodies of `core::ptr::drop_in_place::<T>` built from an unchanged harness of another packet.
Every byte outside the recorded relocation fields is equal, and `census.py` also checks each operand destination
(the shared operand check of `RE-010-alt-trading-state-json-decoders/census.py`). None was registered before this packet.

| Start | Bytes | Build | Harness type dropped (names are reconstruction stand-ins) |
|---|---:|---|---|
| 0x34a8150, 0x34a88c0 | 225 each | a, b | `Option<Option<(u64, UniqueKeyState<(), Validator, NoVoter, ()>)>>` |
| 0x34a87a0 | 217 | a, b | `Option<Option<(EthEventId, UniqueKeyState<UserUsd, Validator, CValidator, ()>)>>` |
| 0x34ab690, 0x34ac080 | 259 each | a | `DedupSortedIter<u64, UniqueKeyState<(), Validator, NoVoter, ()>, vec::IntoIter<_>>` |
| 0x34abf00 | 254 | a | `DedupSortedIter<EthEventId, UniqueKeyState<UserUsd, Validator, _, ()>, vec::IntoIter<_>>` |
| 0x3f34230, 0x3f35940 | 294 each | b | `Result<UniqueKeyState<UserUsd, Validator, CValidator, ()>, serde_json::Error>` |
| 0x3f375c0 | 294 | b | `Result<(Hash32, UniqueKeyState<UserUsd, Validator, CValidator, ()>), serde_json::Error>` |
| 0x3f35810, 0x3f36c40 | 304 each | b | `Result<(u64, UniqueKeyState<(), Validator, NoVoter, ()>), serde_json::Error>` |
| 0x3f36150 | 306 | b | `Result<(UserNonce, UniqueKeyState<Hash32, Validator, NoVoter, ()>), serde_json::Error>` |

Build a: default features, 16 codegen units. Build b: feature `second`, 4 codegen units. "a, b" means both builds give the
body. The full symbols are in `census.json`.

* Observation: each target is the complete FDE named above and equals the compiled body outside relocation fields; a one-bit
  flip of each body is rejected (`census.py --verify`).
* Inference: the node functions drop values of these layouts (bridge vote-tracker state: `UniqueKeyState` rows, the
  `DedupSortedIter` of a `BTreeMap` bulk build, and JSON reader results). The windows are tagged `foundation` /
  `rust-core` (compiler drop glue), not first-party credit.
* Unknown: the type names used in the node. The harness types fix layout and drop order only; the labels say so.

## Build

`build.sh OUT` builds `../RE-001-node115-foundation-p07-cgu4-slice-drops/harness` (serde_json 1.0.152, used in place, not
copied) into `OUT/a` and `OUT/b`. That packet registered only two functions from its own part list. This packet compares the
same harness, plus its 16-unit default build, against this part list.

Scratch searches that gave no further windows from this list (not logged): the same harness with feature `second` at 8 and
1 codegen units (8 units gives the same matches minus the three `DedupSortedIter` drops, plus `driftsort_main` near misses
of 1 to 15 differing bytes at 0x36ea6f0, 0x3701050, 0x36fa480, 0x36f55a0, 0x4f406a0, 0x4f407c0), and the harnesses of
RE-010-alt-trading-state-json-decoders, RE-008-alt-state-decoders, RE-001-node115-p06-state-drops-ptr and
RE-001-node115-bole-pool-drops at their default settings.

## Reproduction

```sh
bash research/work-items/RE-001-node115-rust-core-p06-p05-drops/build.sh OUT
python3 research/work-items/RE-001-node115-rust-core-p06-p05-drops/census.py --verify --rebuild OUT/a/release/deps,OUT/b/release/deps
python3 tools/run_tests.py --only tests/test_rust_core_p06_p05_drops_115.py
```

`offline.log` holds two clean `--offline --locked` builds (equal object digests per configuration), the census, the
registration, the verification against the second build and `overlaps.py`.
