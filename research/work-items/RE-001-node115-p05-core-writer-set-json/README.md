# RE-001 #11389 · HyperEvm disabled_core_writer_actions set reader 0x1e35d50

Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static work only. No gate change.

## Result

0x1e35d50..0x1e363bb (1,643 bytes, one `.eh_frame` FDE) is
`<&mut serde_json::Deserializer<StrRead> as Deserializer>::deserialize_seq` with the serde `BTreeSet<(u8, usize)>`
sequence visitor. The compiled body **matches outside relocations** (1,454 bytes raw-equal; the other 189 bytes are
four-byte PC32, PLT32 and GOTPCREL fields, each checked against its target by [census.py](census.py)). One window is
registered, component `foundation`, dependency `vendored-crates` (owner table: `crate:serde_json`, rule
`library-location`). It is library code, not first-party credit.

## Observations

* The callers are the `HyperEvm` JSON reader 0x1e95b10 (field `disabled_core_writer_actions`, field-name strings at
  0x5d3a80 next to `l1_transfers_enabled`) and `SeqAccess::next_element` 0x1d72f40. The field type
  `BTreeSet<(u8, usize)>` is the one in the RE-011-node115-evm-json-readers harness.
* #115 inlines the tuple visitor and `BTreeSet::insert` (the B-tree search over 16-byte keys, node length at offset 0xba)
  and calls `VacantEntry::insert_entry` out of line. The first element is read by `u8::deserialize` (0x1df1480), the
  second by `deserialize_number` (0x1d772e0).
* #115 copies the 32-byte visitor result to a second stack slot before `end_seq` and again after it.

## Reconstruction

[build.sh](build.sh) builds the RE-008 state harness the way RE-001-node115-staking-validator-set-json does (feature
`json`, which matched the `BTreeSet<User>` and `BTreeSet<NodeIp>` readers there), with one more use,
`serde_json::from_str::<BTreeSet<(u8, usize)>>`, and ThinLTO `-import-instr-limit=75`.

The import limit is the only setting that changes this function ([offline.log](offline.log)):

| `-import-instr-limit` | Size | Difference from #115 |
|---:|---:|---|
| 70 | 1,450 | `BTreeMap::insert` not imported, called out of line |
| 75 | 1,643 | none outside relocations |
| 100 | 1,617 | `insert` inlined, but the copy before `end_seq` is gone (moved after the call) |

Outside this packet (scratch builds, not in offline.log): the same harness gives the matched `BTreeSet<User>` reader of
that packet at 1,207 bytes (its #115 size) with limits 70 and 75 and at 1,188 bytes with 80-100, again differing only by
the copy before `end_seq`. The limit is a build device standing for the import budget of the real crate graph of the
node; it is not a claim about the build flags of the node.

## Reproduce

From the repository root, with rustc 1.95.0 and the vendored crates (offline):

~~~sh
p=research/work-items/RE-001-node115-p05-core-writer-set-json
bash $p/build.sh L75 75
python3 -B $p/census.py --verify --rebuild work/p05-cwset/L75/target/x86_64-unknown-linux-gnu/release/deps
~~~

`census.py --verify` without `--rebuild` rechecks the stored body against #115 and rejects a flipped unmasked byte.

## Limits

* Only this function is registered. The other scope functions (0x1d743e0, 0x1d782c0, 0x1de1620, 0x1e3c060) are not
  reproduced by this build.
* No unwind record comparison here; the bulk unwind run covers registered windows.
