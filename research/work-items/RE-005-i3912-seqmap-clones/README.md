# Out-of-line IndexMap clones of the state maps (#3912)

Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static
analysis only; the captured node was never executed.

## What the code is

The 441 B functions at `0x4ed0600..0x4ed3809` (action-wire lead list) are `<indexmap::map::IndexMap<K, V, RandomState> as
Clone>::clone` of indexmap 2.7.1 with `IndexMapCore::clone` inlined: an empty hashbrown table, `RawTable::clone` at
`0x4ecf350`, the inlined `reserve_entries` (capacity cap `isize::MAX / bucket size`, `finish_grow` at `0x5963650`), a call
of the out-of-line `<[Bucket<K, V>] as SpecCloneIntoVec>::clone_into` (`0x5b5..`, see
[RE-005-i3912-indexmap-clones](../RE-005-i3912-indexmap-clones/README.md)), then the copy of the 16 B `RandomState` at
`+0x38`. Observation: the copies differ only in the bucket-size constants and the `clone_into` callee.

## Harness

`harness/` is the harness of RE-005-i3912-indexmap-clones (state types recovered from their decoders, `Clone` derived)
with one new crate, `harness/d` (`family_d`). It takes `<SeqMap<K, V> as Clone>::clone` of each of the 29 `SeqMap` types
of the harness as a function pointer and calls it, so each map clone is instantiated once, in a crate of its own, and
emitted out of line. `harness/b/src/main.rs` calls `family_d::run`. With `family_d` built at 8 codegen units, ThinLTO
inlines `IndexMapCore::clone` into `IndexMap::clone` and keeps `clone_into` apart, as in #115; `SeqMap::clone` is a 5 B
tail jump to it. Builds run through the fixed path `/tmp/node115-re005-i3912-seqmap-clones` (a symlink to the checkout),
because the codegen-unit split depends on crate hashes, which depend on the path.
Inference, not proven: #115 kept these clones out of line for its own reasons (many callers or a CGU boundary); the
function pointers here are a means to reproduce the same code, not a claim about the original source.

## Result

| Component | Dependency | Windows | Bytes |
| --- | --- | ---: | ---: |
| foundation | vendored-crates: indexmap `IndexMap::clone` | 15 | 6,615 |

5,941 bytes are raw-equal; the rest are relocation fields (calls, the empty-group constant, the panic location), masked
and recorded in `census.json`. The operand checks of RE-008-alt-state-decoders/census.py pass (every data operand
agrees). 9 distinct compiled bodies. All 15 extents were unregistered when this packet was written; 6 further matches of
the same build were already registered by other packets and are not taken (`not_selected` in `census.json`).

The bytes fix the bucket size only, not the key and value types: several harness types give the same body (`also` in
`census.json`). The labels therefore name `IndexMap<K, V, RandomState>` and give the harness instance as an example.
This is upstream crate code (`dependency: vendored-crates`), not first-party credit.

## Not matched

`0x4ed0440`, `0x4ed25d0`, `0x4ed3490` (441 B, 6 to 9 bytes differ from the nearest harness body),
`0x4ed0bd0`, `0x4ed1350` (457 B), `0x4ed0da0` (459 B), `0x4ed0f70` (540 B), `0x4ed07c0`, `0x4ed2790`, `0x4ed2b70`,
`0x4ed2020`, `0x4ed18a0`, `0x4ed3810` (other shapes). Other `family_d` codegen-unit counts give no further window
(`offline.log`).

## Replay

```sh
P=research/work-items/RE-005-i3912-seqmap-clones
F=/tmp/node115-re005-i3912-seqmap-clones; ln -s "$PWD" $F
export CARGO_TARGET_DIR=$PWD/work/target-seqmap RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
(cd $F/$P/harness && cargo +1.95.0 build --release --offline --locked \
  --config profile.release.package.family_c.codegen-units=6 --config profile.release.package.family_d.codegen-units=8) || true
python3 $P/clones.py --verify --rebuild $CARGO_TARGET_DIR/release/deps --build dcgu8
python3 -m unittest tests.test_seqmap_clones_115
```

The final link of `family_b_bin` fails on the jemalloc symbols, as in the harness it is copied from; the compared
post-ThinLTO objects are written before it. `offline.log` holds the commands and outputs. No gate changes.
