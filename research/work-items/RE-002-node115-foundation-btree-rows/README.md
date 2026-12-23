# RE-002 node #115: B-tree removal, splitting and bulk building for nine row layouts

Node #115 only, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Result.** The probe crate in `src/`, compiled with Rust 1.95.0, emits 13 functions that equal 14 complete `.eh_frame` FDEs
(33,930 bytes). Every byte outside a relocation field and every exception table is equal, referenced constants are equal, and
each of the 476 relocation fields resolves consistently (one source symbol, one destination). All 14 are code of the Rust
`alloc` library (`dependency: rust-alloc`). No first-party credit and no gate.

| Window | Bytes | Function | Stand-in row |
| --- | ---: | --- | --- |
| `0x1cd2110` | 2,438 | `BTreeMap::split_off` | 8-byte key, 88 plain bytes |
| `0x3536100` | 2,407 | `BTreeMap::split_off` | `(i32, u32, u32)`, 24 plain bytes |
| `0x3536a70` | 2,200 | `BTreeMap::split_off` | `i32`, pair of two words |
| `0x1d57bd0` | 1,059 | `remove_leaf_kv` (the `retain` closure) | 32-byte key, 88 bytes with one destructor at `+0x10` |
| `0x1d4cab0` | 941 | `remove_leaf_kv` (the `remove` closure) | same row |
| `0x35a0ed0`, `0x35abe60` | 3,111 each | `remove_leaf_kv` (the `retain` closure) | one-byte key, a tree |
| `0x35b1eb0` | 2,198 | `remove_leaf_kv` (the `retain` closure) | 12-byte key, vector of 328-byte items |
| `0x3545ff0` | 2,989 | `NodeRef::bulk_push` | 8-byte key, two `L1Map`s (32- and 16-byte rows) and a tree |
| `0x4d0aab0` | 2,933 | `NodeRef::bulk_push` | 20-byte key, 176 bytes with a large destructor |
| `0x4cae7e0` | 2,506 | `NodeRef::bulk_push` | one-byte key, byte vector and a value with a large destructor |
| `0x4ce10b0` | 2,653 | `NodeRef::bulk_push` | 8-byte key, the 608-byte value |
| `0x4cf7010` | 2,652 | `NodeRef::bulk_push` | one-byte integer key, the 608-byte value |
| `0x4cfa140` | 2,732 | `NodeRef::bulk_push` | one-byte nested enum key, the 608-byte value |

`0x35abe60` is a second copy of `0x35a0ed0`; both were compared directly.

## Observations

- `0x4cfa140` compares two one-byte keys in two steps, with limits `0x12` and `0xa`. That is the derived equality of an enum
  whose first variant holds an enum whose first variant holds a third enum: tags 0 to 9 for the innermost, 10 to 17 for the
  unit variants of the middle one, 18 and more for the outer one. The number of outer variants is not fixed by the code.
- The 608-byte value (`Report`) starts with a word that has a two-value niche and holds byte and word vectors at `+0x28`, `+0x40` and
  `+0x60` and two optional 176-byte values at `+0x98` and `+0x148`. The offsets come from its destructor `0x4c331e0`, which calls
  `0x4c321d0` for each present 176-byte value (registered elsewhere as the drop of the rolling record writer).
- `bulk_push` drops a duplicate row on its hot path and pending rows on unwind paths. In `0x4d0aab0` and `0x4cae7e0` the hot path
  calls `0x4df6090` and the unwind paths call `0x4c321d0`: two copies of one destructor. The probe has the same split, with two
  local copies of `drop_in_place::<Large<_>>`, and the test checks it.
- The two copies need more than one key per value. With one key the destructor of the pair absorbs the only use of the value
  destructor, and the hot path passes the pair (`0x4d0aab0`: 2,948 bytes, control in `offline.log`).
- `0x3536100` compares the second and third key word unsigned and the first one signed.

## Method and controls

Both builds have the same source and flags and differ in the number of codegen units (256 and 4). The 256-unit build alone gives
all 14; `--compare-builds` lists what the 4-unit build gives. `offline.log` holds the raw output of the build, the replay, the test
and seven controls that change one thing each:

- a two-byte integer key instead of the nested enums, no second key for the 176-byte value, three signed key fields, an array
  value instead of a pair, no `split_off` caller and a larger value all miss their window;
- a 32-byte byte array instead of the four-word key gives the *same* `remove_leaf_kv`. Removal by handle never compares keys, so
  that window fixes the key's size and not its type.

## Unknowns

- Types are layout stand-ins chosen until the code was equal. A match fixes sizes, offsets that the function touches, niches and
  which destructors are separate functions; not the types or their names.
- Equal library code does not identify its caller. The owners of the maps are not established.
- Not solved: `0x1cd0510` and `0x4ca4ed0` (`split_off`, 32-byte integer key and 32-byte value, 2,507 bytes; 2,523 with
  `ruint::Uint<256, 4>`), and `0x4cdade0` (`bulk_push`, 2,977 bytes; an equal body was seen only in a 4-unit build with other
  code beside it, so it is not claimed here).

## Reproduction

```sh
python3 -B research/work-items/RE-002-node115-foundation-btree-rows/rebuild.py --build "$TMPDIR/btree-rows"
python3 -B research/work-items/RE-002-node115-foundation-btree-rows/rebuild.py --compare-builds "$TMPDIR/btree-rows"
python3 -B research/work-items/RE-002-node115-foundation-btree-rows/rebuild.py
python3 -B -m unittest tests.test_node115_foundation_btree_rows
```

The first command compiles both builds and fails if a stored body changes. The third needs no compiler. Crates come from
vendored copies in this repository. Nothing is executed. The probe source is MIT.
