# RE-008 #3928 · Partial: indented JSON writers of open, triggered and trailing orders

Target: Linux x86-64 node #115,
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Question: which source and build shape makes published serde_json 1.0.154 code over `&mut Vec<u8>` equal to the uncompared body
0x25dd560, its helpers, and the two trigger records written through 0x2599c00? This continues
[RE-008-node115-oracle-tracker-json-writers](../RE-008-node115-oracle-tracker-json-writers/README.md).

## Result

**7 functions, 5,624 bytes are equal to #115 outside relocation fields** (5 distinct bodies). None was registered before. Extents,
relocations and operand counts are in [census.json](census.json); the bodies are in [bodies.bin](bodies.bin).

| start | bytes | body | callers seen in the target |
| --- | ---: | --- | --- |
| 0x25dd560 | 1,352 | writer of the open order record: `coin` to `cloid`, 16 fields | 0x22b89c0, 0x23f6ec0, 0x25b8e50 |
| 0x25b8e50 | 974 | `serialize_entry::<str, Vec<open order>>`, the `children` field | 0x25dd560 |
| 0x260da70 | 322 | `serialize_field::<Option<16-byte id>>`, the `cloid` field | 0x25dd560 |
| 0x2402c00, 0x2403cd0 | 711 | writer of a record with the fields `c` (resting order) and `t` (trigger) | 0x23fb2c0, 0x255fba0; 0x23fbba0, 0x2589bc0 |
| 0x2d38000, 0x2d38ca0 | 777 | writer of a record with the fields `a`, `b`, `c`, `r` (`a` and `b` left out when empty) | 0x23fbba0 for the first |

The open order writer and its `children` writer call each other, so the record holds a list of itself.

## Method

[harness](harness) is an independently written crate (MIT) over the serde, serde_json, itoa and tikv-jemallocator sources already in this
repository. [build.sh](build.sh) builds the root binary of [builds.tsv](builds.tsv) with its codegen-unit count. The record writers are
derived; field payloads with a writer of their own (`Amount`, `Condition`, `Distance`, `BookSide`, `W<N>`) are stand-ins.

* The open order lives in a small module whose codegen unit merges with the one of the serde_json writers.
* Two more records with the same field types keep the field writers separate functions.
* `a` and `b` are optional non-zero numbers: the niche gives the single-word test of the target.

## Controls

* Corruption: `census.py --verify` flips one unmasked byte of every body and requires the comparison to fail.
* Boundary: every extent is a complete `.eh_frame` range and the equal-length `STT_FUNC` of the compiled object.
* Operands: called functions are unwind-table starts; strings, constants and relocated data are compared.
* Negative: a further candidate of the same build (0x260d6a0, the time field) is not selected; it belongs to another worker.
* Two clean builds in different directories reproduce the bodies ([offline.log](offline.log)).

## Observed, inferred, unknown

* Observed: equal length and equal bytes outside relocation fields, the field names, their order and their offsets.
* Inferred: the record names here (`OpenOrder`, `TriggeredT`, `TrailTD`) are ours; the field types follow from the called writers.
* Not established: the callee 0x2599c00 (writer of the resting order field, 1,850 bytes) is still uncompared.
* The additional roots reproduce how LLVM saw this code. They do not state which other callers the node has.
* Not checked: LSDA contents. Relocation fields are masked; their values were not produced by a link.
* Attribution: generic instances of published crates go to `foundation` with `vendored-crates` as dependency, the record writers to
  `orderbook`.

No gate is changed.

## Reproduce

```sh
p=research/work-items/RE-008-node115-open-order-json-writers
d=$(mktemp -d); bash $p/build.sh $d            # rustc 1.95.0, offline, locked; about a minute
python3 -B $p/census.py --verify --rebuild $d
python3 tools/run_tests.py --only tests/test_node115_open_order_json_writers.py
```

Static analysis only; the captured node was never executed.
