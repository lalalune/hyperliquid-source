# RE-005 #3907 · Readers of insertion-ordered maps from a byte sequence

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses.

Question: why did the readers at 0x4ed4000..0x4ee4000 with a 20-byte key, and the ones that read a byte sequence, stay
unmatched after RE-005-node115-serialization-keyed-map-visitors?

## Observations

23 complete functions, 21,021 bytes, 19,037 raw-equal, from 19 compiled bodies. All bytes outside the recorded relocated
fields are equal. Extents are `.eh_frame` FDEs. `windows.tsv` lists each function with its build and record.

* All are `visit_seq` of the visitor that reads an `IndexMap<K, V, RandomState>` from a sequence of pairs and rejects a
  repeated key. 20 take serde's `SeqDeserializer` over copied bytes, 3 (0x4edaae0, 0x4edde20, 0x4ee33b0) take
  rmp-serde's `SeqAccess`.
* Before the preallocation the target selects zero for a missing hint first and applies the limit afterwards:
  `cmove` precedes `cmp`. The older harness computed the limit first.
* The bodies are equal when the limit helper has the form published in serde's private `size_hint::cautious`, with the
  test for a zero-sized element: `if size_of::<T>() == 0 { 0 } else { min(hint.unwrap_or(0), 1 MiB / size_of::<T>()) }`.
  With the shorter helper of the earlier packet's `links.patch` none of the 23 is equal, in either of its builds.
* The code units decide the rest. `maps8` puts `IndexMap::insert_full` in another unit than the readers. That gives the
  extra copy of the key and the call of the map's drop glue, which 20 functions have. `maps7` keeps both in one unit.
  The three readers whose value owns a `Vec` or a set (0x4ed4800, 0x4ed80f0, 0x4ee00a0) are equal there, without the
  extra copy. No function is equal in both builds.

Both patches apply to the RE-008-fam-a-order-decoders state harness. They hold `links.patch` of
RE-005-node115-serialization-keyed-map-visitors, the helper above and one struct with four more maps. `both.patch` reads
that struct from MessagePack and JSON, `rmp.patch` from MessagePack only; the difference moves the units.

## Checks

`census.py` uses the selection, controls and thread-local check (`gottpoff-ie-le`, offset -0x450, std's `RandomState`
keys only) of the earlier packet. `--verify` repeats the byte and operand comparison from the saved bodies and rejects
extents one byte short or long, a start one byte later, and one flipped byte at the start, middle and end of the unmasked
bytes.

## Reproduce

From the repository root, rustc 1.95.0, pyelftools 0.33, binutils, patch. Static only; no captured or compiled program
is run. The two builds take about 6 minutes.

```sh
p=research/work-items/RE-005-node115-seqmap-cautious-readers
(cd $p && sha256sum -c MANIFEST.sha256)
bash $p/build.sh work/seqm
python3 -B $p/census.py --verify work/seqm | cmp - $p/offline.log
python3 tools/run_tests.py --only tests/test_seqmap_cautious_readers_115.py
```

## Limits

* Equal code does not identify the key and value types. 0x4ed55f0, 0x4ed71c0, 0x4edaf10 and 0x4edd450 come from one
  body, as do 0x4ed4f30 and 0x4ee2cd0. The record column names the harness instance, not a finding about the node.
  `census.json` keeps every operand's destination in `edges`.
* The unit counts and the extra struct are properties of the harness, not of the node's crate layout.
* Still open in this range: 0x4ed74f0 and 0x4ee08d0 (map to a nonce set; 940 and 1,018 bytes here, 910 and 988 in the
  target, because of the key copy), 0x4ed9090 and 0x4edcf20 (key `Oid`, other hasher; the target hashes inside
  `insert_full`, the build in the reader), and 0x4ee2410 and 0x4ee2880 (pair of 248 bytes in the target, 264 here).
* No gate changes.
