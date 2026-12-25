# RE-005 #3907 · Pair-sequence readers of insertion-ordered maps with a random hasher

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses.

Question: why did the readers of `IndexMap<K, V, RandomState>` stay unmatched although the harness that defines them
gives the right length and instruction sequence?

## Observations

32 complete functions, 31,242 bytes, 28,460 raw-equal, from 27 compiled bodies. All bytes outside the recorded relocated
fields are equal. `windows.tsv` lists each function with its build and record.

* 28 functions at 0x4ed4c20..0x4ee3a1a are `visit_seq` of the visitor that reads a map from a sequence of pairs and
  rejects a repeated key, 25 over MessagePack and 3 over a byte sequence. Each loads the per-thread hash keys twice.
* The remaining difference to the compiled objects was the thread-local access only. The object has
  `mov reg, [rip + KEYS@gottpoff]` and `add rdi, [rip + KEYS@gottpoff]`; the target has `mov reg, -0x450` and
  `lea rdi, [rdi - 0x450]`. That is the x86-64 psABI initial-exec to local-exec rewrite that a linker applies when it
  links an executable. `tools/byte_progress.py` checks it as `gottpoff-ie-le`, including the register, and every site
  here must refer to std's `RandomState` keys and have offset -0x450. RE-001-foundation-shell-spawn-2b3c9d0 used the
  same rule for tokio's context.
* 4 functions read the staking link enum over JSON: 0x25d9d70 and 0x46a0bf0 its `deserialize`, 0x1dcd1e0 and 0x3f691b0
  the next pair of a user and a link.

`links.patch` holds the changes to the RE-008-fam-a-order-decoders state harness: the two corrections described in
RE-005-node115-serialization-unit-partitions and one more module with records that have a second set of callers.

## Checks

`census.py` uses the selection and the controls of RE-005-node115-serialization-unit-partitions and adds the thread-local
field. `--verify` repeats the byte and operand comparison from the saved bodies and rejects extents one byte short or
long, a start one byte later, and one flipped byte at the start, middle and end of the unmasked bytes.

## Reproduce

From the repository root, rustc 1.95.0, pyelftools 0.33, binutils, patch. Static only; no captured or compiled program
is run. The two builds take about 5 minutes.

```sh
p=research/work-items/RE-005-node115-serialization-keyed-map-visitors
(cd $p && sha256sum -c MANIFEST.sha256)
bash $p/build.sh work/kunits
python3 -B $p/census.py --verify work/kunits | cmp - $p/offline.log
python3 tools/run_tests.py --only tests/test_serialization_keyed_map_visitors_115.py
```

## Limits

* Equal code does not identify the key and value types. Several maps have the same layout: 0x4ed4c20, 0x4ed6eb0,
  0x4edf090 and 0x4ee3710 come from one body, as do 0x4ede980 and 0x4ee1110. The record column names the harness
  instance, not a finding about the node. `census.json` keeps every operand's destination in `edges`.
* The unit counts are a property of the harness. The byte-sequence readers with a 20-byte key (0x4ed5920, 0x4edb240,
  0x4ed87c0, 0x4ee2410, 0x4edf3a0 and others) stay open: with five units they have one more copy of the key.
* No gate changes.
