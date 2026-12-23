# Out-of-line IndexMap clones with Copy buckets (#3912)

Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static
analysis only; the captured node was never executed.

Follow-up to [RE-005-i3912-seqmap-clones](../RE-005-i3912-seqmap-clones/README.md) and
[RE-005-i3912-seqmap-clones-2](../RE-005-i3912-seqmap-clones-2/README.md): eight of the functions on their "Not matched"
lists (action-wire part p04 list).

## What the code is

`<indexmap::map::IndexMap<K, V, RandomState> as Clone>::clone` of indexmap 2.7.1 with `IndexMapCore::clone` inlined, for
buckets whose elements are plain copies: there is no `clone_into` call; the bucket copy loop is inlined. Observation
(disassembly): each body has the empty-table setup, `RawTable::clone` at `0x4ecf350`, the inlined `reserve_entries`
(capacity cap `isize::MAX / bucket size`, `finish_grow` `0x5963650` with the bucket size in `r9d`) and the copy of the
16 B `RandomState` at `+0x38`.

| Extent | Bytes | Bucket | Harness instance |
| --- | ---: | ---: | --- |
| `0x4ed07c0..0x4ed09cc` | 524 | 24 B | `SeqMap<SettledOutcome, SettledQuestion>` |
| `0x4ed0bd0..0x4ed0d99` | 457 | 48 B | `SeqMap<Address, User>` (also `SeqMap<User, User>`) |
| `0x4ed0da0..0x4ed0f6b` | 459 | 64 B | `SeqMap<User, PriorityGasPaid>` |
| `0x4ed0f70..0x4ed118c` | 540 | 64 B | `SeqMap<User, MainAgent>` |
| `0x4ed1350..0x4ed1519` | 457 | 48 B | `SeqMap<Address, User>` (also `SeqMap<User, User>`) |
| `0x4ed2020..0x4ed2247` | 551 | 40 B | `SeqMap<User, u64>` |
| `0x4ed2790..0x4ed29a1` | 529 | 32 B | `SeqMap<Cloid, Oid>` |
| `0x4ed2b70..0x4ed2d81` | 529 | 24 B | `SeqMap<Perp, f64>` |

The bytes fix the bucket size and the copy pattern, not the key and value types, so the labels name
`IndexMap<K, V, RandomState>` and give the harness instance as an example. In the harness the out-of-line function is
the derived `Clone` of the newtype `SeqMap(IndexMap)`, whose body is the map clone; `clones.py` selects these.

## Harness

`harness/` is the harness of RE-005-i3912-seqmap-clones-2 with `harness/d/src/lib.rs` reduced to fourteen
function-pointer clones of the Copy-bucket `SeqMap` types. With only these in `family_d`, 2 codegen units put
`indexmap::map` and `indexmap::map::core` code in one unit, so ThinLTO inlines `IndexMapCore::clone` into the map clone,
as in #115. With the full list of RE-005-i3912-seqmap-clones-2 the core clone of these types stays out of line at every
count from 4 to 16, and at 2 everything is inlined into larger bodies. `family_d` still depends on `indexmap` and on
`serde_json` with `preserve_order` as in the -2 harness, so `Cargo.lock` is the same. Builds run through the fixed path
`/tmp/node115-re005-i3912-seqmap-clones-3` (a symlink to the checkout), because the codegen-unit split depends on crate
hashes, which depend on the path. Inference, not proven: the count reproduces a codegen-unit merge of #115; it is not
a claim about its build settings.

## Result

| Component | Dependency | Windows | Bytes |
| --- | --- | ---: | ---: |
| foundation | vendored-crates: indexmap `IndexMap::clone` | 8 | 4,046 |

3,711 bytes are raw-equal; the rest are relocation fields (calls, the empty-group constant, the panic locations),
masked and recorded in `census.json`. The operand checks of RE-008-alt-state-decoders/census.py pass. 7 distinct
compiled bodies. All 8 extents were unregistered on `origin/main` when this packet was written. This is upstream crate
code, not first-party credit.

## Not matched

Codegen-unit counts 1, 3, 4, 5, 6, 7 and 8 give no window (sweep output at the end of `offline.log`). Still open in the
band: `0x4ed18a0` (561 B, 48 B buckets), `0x4ed3810` (519 B, 232 B buckets) and `0x4ed3490` (72 B buckets, see the -2
README).

## Replay

```sh
P=research/work-items/RE-005-i3912-seqmap-clones-3
F=/tmp/node115-re005-i3912-seqmap-clones-3; ln -s "$PWD" $F
export CARGO_TARGET_DIR=$PWD/work/target-seqmap3 RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
(cd $F/$P/harness && cargo +1.95.0 build --release --offline --locked \
  --config profile.release.package.family_c.codegen-units=6 --config profile.release.package.family_d.codegen-units=2) || true
python3 $P/clones.py --verify --rebuild $CARGO_TARGET_DIR/release/deps --build dcgu2
python3 -m unittest tests.test_seqmap_clones_3_115
```

The final link of `family_b_bin` fails on the jemalloc symbols, as in the packets this harness is copied from; the
compared post-ThinLTO objects are written before it. No gate changes.
