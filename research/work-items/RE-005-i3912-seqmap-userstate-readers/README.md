# RE-005 #3912 · Two byte-sequence readers of insertion-ordered user-state maps

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses.

## Observations

2 complete functions, 2,507 bytes, 2,327 raw-equal, from 2 compiled bodies. All bytes outside the recorded relocated
fields are equal, and every relocated field reaches a destination consistent with its symbol (operand check of
RE-005-node115-serialization-keyed-map-visitors, with its thread-local check: `gottpoff-ie-le`, std's `RandomState`
keys only). Extents are `.eh_frame` FDEs.

| Start | Bytes | Raw-equal | Harness instance |
| --- | ---: | ---: | --- |
| 0x4ed5920 | 1,318 | 1,228 | `Pairs<User, PerpUserState, RandomState>::visit_seq::<SeqDeserializer<..>>` |
| 0x4edb240 | 1,189 | 1,099 | `Pairs<User, SpotUserState, RandomState>::visit_seq::<SeqDeserializer<..>>` |

* Both are `visit_seq` of the visitor that reads an `IndexMap<K, V, RandomState>` from a sequence of pairs and rejects
  a repeated key, here over serde's `SeqDeserializer` of copied bytes.
* The bodies come from build `maps7` of RE-005-node115-seqmap-cautious-readers (same harness, `both.patch` copied here
  unchanged, codegen units 7 for the harness crate, features `exchange second`). That packet's census selects only
  the rows of its own `windows.tsv`, which leaves these two out; neither extent was registered on main
  (6f2ec18bae) when this census ran.
* offline.log holds the verify output against a fresh build made with this packet's build.sh.

## Reproduce

From the repository root, rustc 1.95.0, pyelftools 0.33, binutils, patch. Static only; no captured or compiled program
is run. The build takes about 3 minutes.

```sh
p=research/work-items/RE-005-i3912-seqmap-userstate-readers
(cd $p && sha256sum -c MANIFEST.sha256)
bash $p/build.sh work/seqm
python3 -B $p/census.py --verify work/seqm | cmp - $p/offline.log
python3 tools/run_tests.py --only tests/test_seqmap_userstate_readers_115.py
```

## Limits

* Equal code does not identify the key and value types. The record column names the harness instance whose layout
  gives these bytes, not a finding about the node's type names.
* Component `foundation` follows the sibling packets of this map reader family.
* Still open in this range, not registered: 0x4ee1950 (1,186 B, closest to the SpotUserState byte-sequence reader),
  0x4ee2410 and 0x4ee2880 (closest to the FeeUserState readers), 0x4ed74f0, 0x4ee08d0 and 0x4ed87c0, 0x4ed9090 and
  0x4edcf20 (Oid keys). No score for them is recorded here.
* No gate changes.
