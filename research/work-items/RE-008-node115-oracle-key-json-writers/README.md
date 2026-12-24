# RE-008 #3928 · Partial: indented JSON writers of the reference oracle key, the action broadcaster and (u8, u64) sets

Target: Linux x86-64 node #115,
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Question: which source and build shapes make published serde_json 1.0.154 code over `&mut Vec<u8>` equal to six more uncompared
writers? This continues [RE-008-node115-order-json-writers](../RE-008-node115-order-json-writers/README.md).

## Result

**6 functions, 11,299 bytes are equal to #115 outside relocation fields** (3 distinct bodies). None was registered before. Extents,
relocations and operand counts are in [census.json](census.json); the bodies are in [bodies.bin](bodies.bin).

| start | bytes | body | caller seen in the target |
| --- | ---: | --- | --- |
| 0x259cc50, 0x4659f40, 0x508d230 | 1,954 | indented `serialize_entry::<str, BTreeSet<(u8, u64)>>` | `serialize_field` 0x2a1b280, 0x43ca8c0, 0x5671f00 |
| 0x3c12b00, 0x54828b0 | 1,543 | indented writer of the enum `{Evm(32-byte hash), Broadcaster(address)}` | `serialize_field` 0x3d2bb80, 0x4e0aed0 |
| 0x36706f0 | 2,351 | indented writer of the reference oracle key `{s: special, p: (index, kind)}` | 0x45eeb70, 0x45f2f30, 0x4619e90 |

## Method

[harness](harness) is an independently written crate (MIT) over the serde, serde_json, itoa and tikv-jemallocator sources already in this
repository. [build.sh](build.sh) builds the root binaries of [builds.tsv](builds.tsv) with their codegen-unit counts. The crate has value
types and roots; every writer is derived or published generic code.

* The enums live in a small module. Its codegen unit merges with the one of the serde_json writers, so the match is lowered early.
* The index inside the oracle key is a newtype of a second, large module (thirty `Wide` records). It is imported and inlined late.
* `Tuples` has tuple variants of other lengths. `serialize_tuple_variant` keeps its length argument for that reason.
* A second hash size keeps the lengths of `serialize_raw` arguments.

## Controls

* Negative: the oracle key group at 3 codegen units gives 2,371 bytes (target 2,351).
* Corruption: `census.py --verify` flips one unmasked byte of every body and requires the comparison to fail.
* Boundary: every extent is a complete `.eh_frame` range and the equal-length `STT_FUNC` of the compiled object.
* Operands: called functions are unwind-table starts; strings, constants, jump tables and relocated data are compared.
* Two clean builds in different directories reproduce all bodies ([offline.log](offline.log)).

## Observed, inferred, unknown

* Observed: equal length and equal bytes outside relocation fields, and the callers in the table.
* Inferred: the type names. The variant strings `Evm`, `Broadcaster`, `s`, `p` are in the target; the Rust names of the records are not.
* The additional roots and records reproduce how LLVM saw this code. They do not state which other callers the node has.
* Not checked: LSDA contents, vtable entries. Relocation fields are masked; their values were not produced by a link.
* Attribution: the writer of the oracle key goes to `risk`, that of the broadcaster to `action-wire`; the generic set writer goes to
  `foundation` with `vendored-crates` as dependency.
* Still open: the element writers 0x26095c0 and 0x5114130 of the same key (1,966 bytes, the key writer in line).

No gate is changed.

## Reproduce

```sh
p=research/work-items/RE-008-node115-oracle-key-json-writers
d=$(mktemp -d); bash $p/build.sh $d            # rustc 1.95.0, offline, locked; a few minutes
python3 -B $p/census.py --verify --rebuild $d
python3 tools/run_tests.py --only tests/test_node115_oracle_key_json_writers.py
```

Static analysis only; the captured node was never executed.
