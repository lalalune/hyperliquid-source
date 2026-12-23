# Three more out-of-line IndexMap clones: buckets of 104, 64 and 72 bytes (#3912)

Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static
analysis only; the captured node was never executed.

## What the code is

Observation: `0x4ed0440`, `0x4ed25d0` and `0x4ed3490` (441 B each) have the shape of the 15 windows of
[RE-005-i3912-seqmap-clones](../RE-005-i3912-seqmap-clones/README.md): `<indexmap::map::IndexMap<K, V, RandomState> as
Clone>::clone` of indexmap 2.7.1 with `IndexMapCore::clone` inlined (`RawTable::clone` at `0x4ecf350`, inlined
`reserve_entries`, `finish_grow` at `0x5963650`, an out-of-line `clone_into`, then the 16 B `RandomState` copy). They
differ from those 15 only in the bucket size: `0x68` (`0x4ed0440`, cap `0x13b13b13b13b13b`), `0x40` (`0x4ed25d0`, cap
`0x1ffffffffffffff`) and `0x48` (`0x4ed3490`, cap `0x1c71c71c71c71c7`). That packet's README lists them as "not matched"
because its harness has no map with these bucket sizes.

Callees in #115 (observation): `0x4ed0440` calls `clone_into` `0x5b51ac0`, registered as
`<[indexmap::Bucket<String, serde_json::Value>] as SpecCloneIntoVec>::clone_into`; `0x4ed25d0` calls `0x5b51ee0` and
`0x4ed3490` calls `0x5b54a80` (both unregistered). Inference, not proven: `0x4ed0440` is the map clone inside
`serde_json::Map<String, Value>::clone` (preserve_order); the other key and value types are not known.

## Harness

`harness/` is the harness of RE-005-i3912-seqmap-clones with three lines of `harness/d/src/lib.rs` changed: the
function-pointer instances `SeqMap<User, String>`, `SeqMap<User, u64>` and `SeqMap<User, Vec<SubAccount>>` are replaced
by `SeqMap<String, (String, u64, u64)>`, `SeqMap<String, [u64; 9]>` and `SeqMap<[u8; 32], Vec<u64>>`, whose buckets
are 72, 104 and 64 bytes. This is a build device: the bytes fix the bucket size only, and the labels say so.
Adding the three as extra lines instead (or in a separate crate) changes the codegen-unit split of `family_d`; then
`IndexMapCore::clone` is no longer inlined into `IndexMap::clone`, or the `finish_grow` result test is a dword compare
instead of the byte compare of #115 (negative results in `offline.log`). Builds run through the fixed path
`/tmp/node115-re005-i3912-seqmap-clones-b` (a symlink to the checkout), because the split depends on crate hashes,
which depend on the path.

## Result

| Component | Dependency | Windows | Bytes |
| --- | --- | ---: | ---: |
| foundation | vendored-crates: indexmap `IndexMap::clone` | 3 | 1,323 |

1,190 bytes are raw-equal; the rest are relocation fields (calls, the empty-group constant, the panic location), masked
and recorded in `census.json`. All three extents were unregistered on main when this packet was written; 21 other
matches of the same build were already registered (`registered` in `census.json`) and are not taken. This is upstream
crate code (`dependency: vendored-crates`), not first-party credit. No gate changes.

Registration (2026-12-23): before this packet reached main, RE-005-i3912-seqmap-clones-2 (commit 1f4e098424)
registered its own compiled matches for `0x4ed0440` and `0x4ed25d0`. Those two stay in `census.json` as a
reproduction but are not registered again (`already_registered` in `plan.json`). This packet registers one
window, `0x4ed3490` (441 B), which replaces the unmatched same-extent candidate of RE-001-i3929-indexmap-grow-tags.

## Replay

```sh
P=research/work-items/RE-005-i3912-seqmap-clones-b
F=/tmp/node115-re005-i3912-seqmap-clones-b; ln -sfn "$PWD" $F
export CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=$PWD/work/target-seqmap-b RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
(cd $F/$P/harness && cargo +1.95.0 build --release --offline --locked \
  --config profile.release.package.family_c.codegen-units=6 --config profile.release.package.family_d.codegen-units=8) || true
python3 $P/clones.py --verify --rebuild $CARGO_TARGET_DIR/release/deps --build dcgu8
python3 -m unittest tests.test_seqmap_clones_b_115
```

The final link of `family_b_bin` fails on the jemalloc symbols, as in the harness it is copied from; the compared
post-ThinLTO objects are written before it. `offline.log` holds the commands and outputs.
