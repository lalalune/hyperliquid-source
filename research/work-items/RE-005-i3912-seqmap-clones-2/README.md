# More out-of-line IndexMap clone code of the state maps (#3912)

Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static
analysis only; the captured node was never executed.

Follow-up to [RE-005-i3912-seqmap-clones](../RE-005-i3912-seqmap-clones/README.md), whose "Not matched" list names
`0x4ed0440` and `0x4ed25d0`, and to [RE-005-i3912-indexmap-clones](../RE-005-i3912-indexmap-clones/README.md), whose
"Not matched" list names `0x5b528b0`. All three extents were on the action-wire part lists (p04 and p05).

## What the code is

| Extent | Bytes | Code | Dependency |
| --- | ---: | --- | --- |
| `0x4ed0440..0x4ed05f9` | 441 | `<IndexMap<String, serde_json::Value, RandomState> as Clone>::clone` (the map of `serde_json::Map` with `preserve_order`) | vendored-crates (indexmap) |
| `0x4ed25d0..0x4ed2789` | 441 | `<IndexMap<K, V, RandomState> as Clone>::clone`, 64 B buckets | vendored-crates (indexmap) |
| `0x5b528b0..0x5b52b09` | 601 | `<[Bucket<User, FeeUserState>] as SpecCloneIntoVec>::clone_into` | rust-alloc |

Observations (disassembly of #115):

- `0x4ed0440` has the `IndexMap::clone` shape of the sibling packet (empty table, `RawTable::clone` at `0x4ecf350`,
  inlined `reserve_entries` with cap `0x13b13b13b13b13b` = `isize::MAX / 104` and element size `0x68`, call of
  `clone_into` `0x5b51ac0`, copy of the `RandomState` at `+0x38`). `0x5b51ac0` and the `Bucket::clone` `0x5b4a330` are
  registered as the `Bucket<String, serde_json::Value>` clone code by
  [RE-008-i3912-json-value-clone](../RE-008-i3912-json-value-clone/README.md), and `0x5b51ac0` calls `0x4ed0440` back
  (the nested `Value::Object`). Its five callers are `0x50d9f0a` and `0x50da399` (in `0x50d9c50`), `0x5b493a8`
  (`Vec<Value>::clone` `0x5b491c0`), `0x5b4a44d` (`Bucket::clone` `0x5b4a330`) and `0x5b51cba` (`clone_into` `0x5b51ac0`).
  RE-008-i3912-json-value-clone recorded this body as a near miss: its build compiled the result test after the first
  `finish_grow` call as `cmp dword [rsp+0x38],1 / jne`, where #115 has `cmp byte [rsp+0x38],0 / je`. Here, with
  `IndexMapCore::clone` inlined into an out-of-line `IndexMap::clone`, the byte form comes out as in #115.
- `0x4ed25d0` has the same shape with 64 B buckets (cap `0x1ffffffffffffff`) and calls `clone_into` `0x5b51ee0`
  (unregistered), which calls the `VecDeque` clone `0x5843970` twice. Its one caller is `0x55ed8b1`, in the 40,220 B
  function `0x55ea030` that also calls the four 441 B map clones `0x4ed1520`, `0x4ed16e0`, `0x4ed1ae0`, `0x4ed1ca0`.
- `0x5b528b0` is called once, from `0x4ed2301` in `0x4ed2250`, which RE-005-i3912-seqmap-clones registered as the
  `IndexMap::clone` of its `User, FeeUserState` instance.

Inference, not proven: `0x4ed25d0` is the clone of `AgentTracker`'s `SeqMap<Address, VecDeque<u64>>` nonce map
([RE-009-abci-agent-drop](../RE-009-abci-agent-drop/README.md) finds that field with a 64 B bucket stride). The bytes
of this function fix only the bucket size, so the label names `IndexMap<K, V, RandomState>` and gives the harness
instance as an example, as the sibling packet does.

## Harness

`harness/` is the harness of RE-005-i3912-seqmap-clones with two changes in `harness/d` (`family_d`):

- two more function-pointer clones: `SeqMap<Address, VecDeque<u64>>` and `indexmap::IndexMap<String, serde_json::Value>`;
- `family_d` depends on `indexmap` 2.7.1 and on `serde_json` 1.0.154 with `preserve_order` (feature unification turns
  it on for the whole harness; `Cargo.lock` gains the `indexmap` dependency of `serde_json` and `foldhash`, which is
  locked but not used by these bodies).

Builds run through the fixed path `/tmp/node115-re005-i3912-seqmap-clones-2` (a symlink to the checkout), because the
codegen-unit split depends on crate hashes, which depend on the path. Two `family_d` codegen-unit counts are used, with
`family_c` at 6: 7 gives the two map clones and 3 gives the `clone_into`. In the 7-unit build the
`SeqMap<Address, VecDeque<u64>>` clone is the out-of-line function and holds the inlined `IndexMap::clone`;
`clones.py` therefore also selects `SeqMap` clones (a derived newtype clone whose body is the map clone). Inference,
not proven: the counts reproduce a codegen-unit merge of #115; they are not a claim about its build settings.

## Result

| Component | Dependency | Windows | Bytes |
| --- | --- | ---: | ---: |
| foundation | vendored-crates: indexmap `IndexMap::clone` | 2 | 882 |
| foundation | rust-alloc: `clone_into` | 1 | 601 |
| total | | 3 | 1,483 |

The non-relocation bytes are equal; relocation fields (calls, the empty-group constant, the panic locations) are masked
and recorded in `census.json`, and the operand checks of RE-008-alt-state-decoders/census.py pass. All three extents
were unregistered on `origin/main` when this packet was written. This is upstream crate and sysroot code, not
first-party credit.

## Not matched

Codegen-unit counts 1, 2, 4, 6, 8, 9, 10, 12 and 16 gave no further window (sweep output at the end of `offline.log`).
Still open in the same band: `0x4ed3490` (72 B buckets, `clone_into` `0x5b54a80` out of line; the harness
`Perp, PerpData` instance, also 72 B, inlines its `clone_into`), `0x4ed0bd0`, `0x4ed1350`, `0x4ed18a0` (48 B),
`0x4ed0da0`, `0x4ed0f70` (64 B), `0x4ed07c0`, `0x4ed2b70` (24 B), `0x4ed2790` (32 B), `0x4ed2020` (40 B), `0x4ed3810`
(232 B); these have no out-of-line `clone_into` call.

## Replay

```sh
P=research/work-items/RE-005-i3912-seqmap-clones-2
F=/tmp/node115-re005-i3912-seqmap-clones-2; ln -s "$PWD" $F
export CARGO_TARGET_DIR=$PWD/work/target-seqmap2 RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
for n in 7 3; do
  rm -f $CARGO_TARGET_DIR/release/deps/*_bin-*.rcgu.o* $CARGO_TARGET_DIR/release/deps/*family_d*
  (cd $F/$P/harness && cargo +1.95.0 build --release --offline --locked \
    --config profile.release.package.family_c.codegen-units=6 --config profile.release.package.family_d.codegen-units=$n) || true
  python3 $P/clones.py --verify --rebuild $CARGO_TARGET_DIR/release/deps --build dcgu$n
done
python3 -m unittest tests.test_seqmap_clones_2_115
```

The final link of `family_b_bin` fails on the jemalloc symbols, as in the packets this harness is copied from; the
compared post-ThinLTO objects are written before it. No gate changes.
