# RE-008 #3928 · Partial: indented JSON writer of the oracle tracker entry

Target: Linux x86-64 node #115,
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Question: which source and build shape makes published serde_json 1.0.154 code over `&mut Vec<u8>` equal to the uncompared body
0x25ab440 and its copy 0x509f910? This continues
[RE-008-node115-oracle-key-json-writers](../RE-008-node115-oracle-key-json-writers/README.md).

## Result

**2 functions, 3,334 bytes are equal to #115 outside relocation fields** (1 distinct body). Neither was registered before. Extents,
relocations and operand counts are in [census.json](census.json); the body is in [bodies.bin](bodies.bin).

| start | bytes | body | caller seen in the target |
| --- | ---: | --- | --- |
| 0x25ab440, 0x509f910 | 1,667 | indented `serialize_entry::<str, record>` with the record `{ktm, utl, roc, pxdg}` in line | 0x2d18b90, 0x5180740 (writers of `OracleTracker`) |

The body gives the record's layout: `ktm` at 0x00 (rows of 72 bytes), `utl` at 0x20 (rows of 32 bytes), `roc` at 0x40 (56 bytes, written by
0x2752560), `pxdg` at 0x78 (rows of 48 bytes, left out when empty). The three maps are the two-form map of the node: a deque of rows, or a
B-tree when the capacity word holds the niche value.

## Method

[harness](harness) is an independently written crate (MIT) over the serde, serde_json, itoa and tikv-jemallocator sources already in this
repository. [build.sh](build.sh) builds the root binary of [builds.tsv](builds.tsv) with its codegen-unit count. The writer is derived; the
row values and the key tracker are stand-ins of the size seen in the target (`Track`, `KeyTracker`).

* The record lives in a small module whose codegen unit merges with the one of the serde_json writers.
* Row values and the key tracker can fail to write. Otherwise the compiler proves that the row writers return zero and drops the tests.
* The key tracker starts with a map. Its niche keeps it between `utl` and `pxdg` in memory.

## Controls

* Negative: stand-ins that cannot fail and hold plain words give 1,653 bytes and another field order.
* Negative: the same source at 3 codegen units gives 1,626 bytes.
* Corruption: `census.py --verify` flips one unmasked byte of every body and requires the comparison to fail.
* Boundary: every extent is a complete `.eh_frame` range and the equal-length `STT_FUNC` of the compiled object.
* Operands: called functions are unwind-table starts; strings, constants and relocated data are compared.
* Two clean builds in different directories reproduce the body ([offline.log](offline.log)).

## Observed, inferred, unknown

* Observed: equal length and equal bytes outside relocation fields, the field names, offsets and row sizes above.
* Inferred: the row keys are reference oracle keys (from the callers' packets); what the row values hold is not established here.
* The additional roots reproduce how LLVM saw this code. They do not state which other callers the node has.
* Not checked: LSDA contents. Relocation fields are masked; their values were not produced by a link.
* Attribution: generic instances of published crates go to `foundation` with `vendored-crates` as dependency.

No gate is changed.

## Reproduce

```sh
p=research/work-items/RE-008-node115-oracle-tracker-json-writers
d=$(mktemp -d); bash $p/build.sh $d            # rustc 1.95.0, offline, locked; about a minute
python3 -B $p/census.py --verify --rebuild $d
python3 tools/run_tests.py --only tests/test_node115_oracle_tracker_json_writers.py
```

Static analysis only; the captured node was never executed.
