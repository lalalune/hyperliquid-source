# RE-001 node #115: two L1Map ring-row slice drops (foundation part 7, #3906)

Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis and compilation only; nothing from the node is executed.

## Result

Two complete `.eh_frame` functions of #115 (616 bytes, 578 raw-equal before relocation) equal post-ThinLTO bodies of
`core::ptr::drop_in_place::<[(K, V)]>` from this packet's harness. Every byte outside the recorded relocation fields is equal.
Both were unregistered at the time of the census (`census.json`, 9,644 further harness matches were already registered).

| Start | Bytes | Harness symbol (types are layout stand-ins) |
|---|---:|---|
| 0x452cc40 | 308 | `drop_in_place::<[(User, ValidatorState)]>` |
| 0x452f350 | 308 | `drop_in_place::<[(User, L1Map<User, UserDelegation>)]>` |

* Observation: each is called twice in a row by its callers (for example 0x300c853 and 0x300c85e), the two halves of a ring,
  and each element drop calls an L1Map tuple drop (0x452c640, 0x452eb20) and `btree::map::IntoIter::dying_next` (0x3904b80).
* Inference: these drop the ring rows of an L1Map in its small (`VecDeque`) form. The windows are tagged
  `foundation` / `rust-core` (compiler drop glue), not first-party credit.
* Unknown: the real key and value types. The harness types fix layout and drop order only; the labels say so.

## Build

`harness/` is a copy of `RE-001-node115-vendored-p05-json-access/harness` with one change: serde_json 1.0.152 (the release that
`RE-002-node115-data-objects/versions.tsv` fits) instead of 1.0.154. `build.sh` builds it with feature `second` and
4 codegen units. With the default 16 units the same harness does not reproduce them (scratch search, not logged here).

## Negative results

`nearmiss.py` (output in `offline.log`) shows two JSON struct readers of this list that the same build reproduces in every
instruction except stack-slot offsets: 0x40b3d90 (7,568 bytes, 56 differing bytes, equal length) and 0x4013a70 (3,933 against
3,945 bytes: the same instructions, with some stack displacements in a longer encoding). In scratch builds neither the codegen-unit count nor
serde_json 1.0.154 changed the offsets. These are not registered.

## Reproduction

```sh
bash research/work-items/RE-001-node115-foundation-p07-cgu4-slice-drops/build.sh OUT
python3 research/work-items/RE-001-node115-foundation-p07-cgu4-slice-drops/census.py --verify --rebuild OUT/release/deps
python3 research/work-items/RE-001-node115-foundation-p07-cgu4-slice-drops/nearmiss.py OUT/release/deps
python3 -m unittest tests.test_foundation_p07_cgu4_slice_drops_115
```

`offline.log` holds two clean `--offline --locked` builds (equal object digests), the census, the registration, the
verification against the second build (each window also rejects a one-bit flip), `overlaps.py` (empty) and the near misses.
