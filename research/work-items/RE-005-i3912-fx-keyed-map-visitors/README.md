# RE-005 #3912 · Two pair-sequence readers of insertion-ordered maps with the Fx hasher

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses.

## Observations

2 complete functions, 1,313 bytes, 1,189 raw-equal, from 2 compiled bodies. All bytes outside the recorded relocated
fields are equal and every relocated field reaches a destination consistent with its symbol (`census.py` operand check).

* 0x4edd1e0 (622 B) and 0x4ee2150 (691 B) are `visit_seq` over MessagePack of the visitor that reads a map from a
  sequence of pairs and rejects a repeated key, for `IndexMap<K, V, FxBuildHasher>`. They sit among the 28 RandomState
  readers of RE-005-node115-serialization-keyed-map-visitors, which left these two out (that packet selects its own rows
  in `windows.tsv`). No thread-local access: the Fx hasher has no per-thread keys.
* The bodies come from the same harness and patch as that packet: RE-008-fam-a-order-decoders/state with `links.patch`
  (copied here unchanged), 8 codegen units, features `exchange second` (build `links8`).

## Reproduce

From the repository root, rustc 1.95.0, pyelftools 0.33, binutils, patch. Static only; no captured or compiled program
is run. The build takes about 4 minutes.

```sh
p=research/work-items/RE-005-i3912-fx-keyed-map-visitors
(cd $p && sha256sum -c MANIFEST.sha256)
bash $p/build.sh work/fx
python3 -B $p/census.py --verify work/fx | cmp - $p/offline.log
python3 tools/run_tests.py --only tests/test_fx_keyed_map_visitors_115.py
```

## Limits

* Equal code does not identify the key and value types; the record column names the harness instance whose layout
  gives these bytes (8-byte key, Fx hasher), not a finding about the node's type names.
* Near misses left open (not registered): 0x4edcf20 (693 B, same length as the harness
  `Pairs<Oid, Cloid, Fx>` reader over a byte sequence; the size-hint code differs: `test/cmove` in #115 against an extra
  compare and branch in the harness, which points to a different sequence iterator) and 0x4ee2880 (1,102 B, same
  length as `Pairs<User, FeeUserState>` over MessagePack; #115 scales the bucket index by a shift where the harness
  multiplies, so the bucket size differs).
* No gate changes.
