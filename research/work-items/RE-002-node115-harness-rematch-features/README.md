# RE-002 #11389 · Committed harnesses with Cargo features and small source edits

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Component `foundation`.

**Question.** Batches 01 to 06 built every harness with its default features only. Which uncompared functions do the serde
harnesses reproduce with their other features, and which nearly equal functions are one source detail away?

**Result.** 21 uncompared functions, 32,429 bytes, 30,400 of them raw-equal, from 14 distinct bodies.
[sweep.tsv](sweep.tsv) lists 62 builds with their features and edits. Many more functions matched in these builds, but other
packets on main register them, or another task had claimed them when this list was made. They are not registered here.

| Owner | Windows | Bytes | Raw-equal |
| --- | ---: | ---: | ---: |
| `vendored-crates` | 1 | 20,296 | 19,129 |
| `foundation` (first-party) | 9 | 8,495 | 7,945 |
| `rust-core` | 10 | 3,335 | 3,041 |
| `exchange` (first-party) | 1 | 303 | 285 |

The largest function is `0x1c1e610`, 20,296 bytes: rmp_serde `any_inner` with the visitor of `OutcomeTracker` (21 fields). The struct name
is in the error text that the function passes. Labels follow the rules of batch 01, so some of them still say "type not identified".

## What made them match

- **Feature `second`.** It adds another user of `drop_in_place::<std::io::Error>`, so that the drop is called and not inlined. The
  node has two copies of many JSON readers. The copy at `0x3e..`-`0x41..` calls the drop, the one at `0x1d..`-`0x20..` has it inline.
- **Edit `index-default`.** `SeqMap::default()` is `IndexMap::default()`. The harness wrote `IndexMap::with_hasher(S::default())`. Both give the
  same empty map, but the node stores the two zero words in the order of `IndexMap::default()`. This was the last difference in
  the JSON readers `0x40a9490` (`SpotMeta`) and `0x40de060` (`OutcomeTracker`), which other packets register. `with_capacity_and_hasher(0, S::default())` gives the same bytes, so the two spellings cannot be told apart.
- **Edit `frozen-users`.** `TokenInfo.frozen_users` is `Option<BTreeSet<User>>`. The record then has 0x158 bytes, the stride of the node's
  `Vec<TokenInfo>` drop at `0x3da5370`. Two other harnesses already declared it so. Together with `index-default` it also gives the
  MessagePack reader `0x1c1e610`.
- **Edit `bridge-names`.** The two vote values of the bridge are `UserAndUsd` and `DestinationAndUsd`. The names and field lists are the arguments at
  `0x289b1a0`, `0x36784f0` (10 characters) and `0x289ae20`, `0x3678c30` (17 characters). `RE-009-node115-abci-tracker-json` registers those four.

[edits.json](edits.json) holds the edits. `sweep_features.py` applies them to a copy; the committed harnesses are unchanged.

## What a label claims

Of 543 references, 471 refer to the same thing in the node, 46 to another instance of the same function, 6 to something else,
and 20 are not settled. Each record keeps them in `references` with the node address. The rules are those of
[batch 05](../RE-002-node115-harness-rematch-05/README.md). Harness types are stand-ins unless the text says otherwise. Exception tables are
not compared. No gate changes.

## Replay

```sh
p=research/work-items/RE-002-node115-harness-rematch-features
python3 $p/census.py                                    # rechecks every stored record and reference address
python3 -m unittest tests/test_harness_rematch_115.py -v
echo 'RE-001-node115-vendored-p05-json-access/harness 16 second index-default,frozen-users,bridge-names' > work/plan
python3 $p/sweep_features.py work/rematch06 work/plan   # one row of sweep.tsv
python3 $p/census.py --select 'work/rematch06/*.pkl'    # selects from new builds; registered functions are skipped
```

Output: [offline.log](offline.log).

## Next

Nearly equal functions of the same harness, with the remaining difference:

- `0x40b3d90` (7,568 bytes, `RegisterTemplateArgs`): all instructions equal, one stack slot group 8 bytes higher in the node.
- `0x3f80c30`, `0x3f83c50`, `0x3f84de0`, `0x3f86a60` (17,098 bytes, `RawSignatureTracker`): the harness has one more `mov rax, rbx` before `ret`,
  and one constant is loaded two instructions later. Their address lies among `PhantomData::deserialize` instances.
- `0x3fe29b0`, `0x4068410` (7,680 bytes each, `OrderCore`): `and al, r15b; cmp al, 1` in the harness, `test al, r15b` in the node, and one zero store.
- `0x4050b60` (6,117), `0x4102fb0` (5,888), `0x4013a70` (3,933), `0x40fa5e0` (3,661): equal instructions, different stack slots.
- `0x1f0e470` (17,294 bytes), the inline-drop copy of `0x40de060`, is not matched with default features.
