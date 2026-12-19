# Clone code of the IndexMap-backed state maps (#3912)

Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static
analysis only; the captured node was never executed.

## What the code is

The functions at `0x5b515c0..0x5b54bb3` on the action-wire part 5 list are
`<[indexmap::Bucket<K, V>] as alloc::slice::SpecCloneIntoVec>::clone_into`. Each has one caller at `0x4ed0..0x4ed3`, an
`IndexMapCore<K, V>::clone` (empty hashbrown table, `RawTable::clone` at `0x4ecf350`, `reserve_entries`, then
`entries.clone_from`). The functions at `0x5b4a120..0x5b4aa56` are the `Bucket<K, V>::clone` they call. Together with
the value types they clone (for example `PerpUserState`, whose drop is `0x5b20ed0`), this is the `Clone` of the
exchange state: its `SeqMap` fields are `IndexMap<K, V, RandomState>` of indexmap 2.7.1.

## Harness

`harness/` is the harness of [RE-005-i3912-l1map-rmp-visitors-2](../RE-005-i3912-l1map-rmp-visitors-2/README.md)
(state types recovered from their decoders) with three changes:

- `Clone` is derived on every type of `harness/l` (and on `L1Map`, its store, `SeqMap`, `Action`, `AlloyLog` and the two
  market markers); the `Market` associated types require `Clone`;
- a new crate `harness/c` (`family_c`) clones each state struct that holds a `SeqMap`, so the generic IndexMap clone code
  is instantiated in a crate of its own;
- `pub mod spot_evm` so that crate can name those types.

## Why the codegen-units count matters

In #115 `Vec::truncate` and the element loops are inlined into `clone_into`, while `clone_into` is not inlined into
`IndexMapCore::clone`. In this harness that happens only when rustc merges the codegen unit of the `alloc::vec`
instances with that of the indexmap `Bucket` instances and keeps `indexmap::map::core` apart. Which merge happens depends
on the codegen-units count of `family_c` and on the crate hashes, which depend on the checkout path. Every build below
therefore runs through the fixed path `/tmp/node115-re005-i3912-indexmap-clones` (a symlink to the checkout), as
RE-002-i3929-p12-vote-action-pretty-json does. Three counts are used: 6, 9 and 3. Each window records the build that
produced it (`build` in `census.json`); a window found by an earlier build is not taken again.
Inference, not proven: #115 built this code in a crate whose codegen-unit merge put these instances together in the
same way; the counts used here are a means to reproduce that merge, not a claim about the original build settings.

## Result

| Component | Dependency | Windows | Bytes |
| --- | --- | ---: | ---: |
| assets | first party: derived `Aqav2TokenInfo::clone` (two copies) and `TokenGenesis::clone` | 3 | 1,529 |
| exchange | first party: derived `OutcomeSpec::clone` (four copies) and `Template::clone` (two copies) | 6 | 4,014 |
| foundation | rust-alloc: `clone_into`, `VecDeque` clone, BTreeMap `clone_subtree`, `Vec` extend | 21 | 21,841 |
| foundation | rust-core: `Cloned` iterator methods | 7 | 4,494 |
| foundation | vendored-crates: indexmap `Bucket::clone`, `IndexMapCore::clone` | 6 | 2,874 |
| total | | 43 | 34,752 |

32,266 bytes are raw-equal; the rest are relocation fields, masked. 33 distinct compiled bodies. All 38 extents were
unregistered when this packet was written. 14 windows (9,670 B) are on the action-wire part 5 list; the others are the
same clone code on other lists. The dependency windows are not first-party credit.

### Follow-up: three more first-party Clone impls (2026-12-18)

The cgu6 build also compiles the derived `Clone` of `Aqav2TokenInfo` (0x3915a40, 0x51f7b30), `TokenGenesis` (0x5205b40)
and `Template` (0x3917e70, 0x5209260). The first version of this packet did not select them because their owner was not
fixed. `research/work-items/RE-001-node115-function-owners/type-owners.tsv` now gives reviewed owners (assets, assets,
exchange), so `plan.json` lists them and `clones.py --write <objdir> --build cgu6` added these 5 windows (3,263 B). All 5
extents were unregistered; the operand checks pass and the cgu6 rebuild reproduces their bodies (offline.log). Not taken:
`PerpUserState::clone` (0x2cd7450, 0x44e8ae0, 0x5659c30, 0x5b56360), whose type has no reviewed owner yet. None of the 5
is on the part 5 list; they sit on the storage and abci part lists and belong to the components named above.

## Checks

`clones.py` uses the object reader, operand checks and byte comparison of RE-008-alt-state-decoders/census.py: every
string, jump table and data operand must agree; calls and other relocations are masked and recorded. Only Clone code is
selected (`SELECT` in `clones.py`); the drop glue that these builds also match is left to its owners.

## Not matched

On the part 5 list: `0x5b518c0`, `0x5b51ac0`, `0x5b51ee0`, `0x5b528b0`, `0x5b53c40`, `0x5b540a0`, `0x5b54240`,
`0x5b54a80` (other key and value types, some not yet in the harness), and the `IndexMapCore::clone` callers except two.
`0x5b54240` (`UserCloidTracker`) matched in a scratch build at another path but in none of the three builds here.

## Replay

```sh
P=research/work-items/RE-005-i3912-indexmap-clones
F=/tmp/node115-re005-i3912-indexmap-clones; ln -s "$PWD" $F
export CARGO_TARGET_DIR=$PWD/work/target-imclone RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
for n in 6 9 3; do
  rm -f $CARGO_TARGET_DIR/release/deps/*_bin-*.rcgu.o* $CARGO_TARGET_DIR/release/deps/*family_c*
  (cd $F/$P/harness && cargo +1.95.0 build --release --offline --locked --config profile.release.package.family_c.codegen-units=$n) || true
  python3 $P/clones.py --verify --rebuild $CARGO_TARGET_DIR/release/deps --build cgu$n
done
python3 -m unittest tests.test_indexmap_clones_115
```

The final link of `family_b_bin` fails on the jemalloc symbols, as in the family-b harness; the compared post-ThinLTO
objects are written before it. `offline.log` holds the commands and outputs. No gate changes.
