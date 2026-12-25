# RE-008 #3928 · Partial: JSON writers of the order type, its trigger, order relationships and u64 sets

Target: Linux x86-64 node #115,
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Question: which source and build shapes make published serde_json 1.0.154 code over `&mut Vec<u8>` equal to eight more uncompared
writers? This continues [RE-008-node115-pretty-state-sequences](../RE-008-node115-pretty-state-sequences/README.md), which left
0x260c1a0 open.

## Result

**8 functions, 9,836 bytes are equal to #115 outside relocation fields** (6 distinct bodies). None was registered before. Extents,
relocations and operand counts are in [census.json](census.json); the bodies are in [bodies.bin](bodies.bin).

| start | bytes | body | caller seen in the target |
| --- | ---: | --- | --- |
| 0x25b9e40 | 1,509 | compact `serialize_entry::<str, OrderTypeWire>`, order type and `Tif` in line | 0x293aea0 |
| 0x2598f40 | 1,244 | indented `serialize_entry::<str, OrderTypeWire>`, order type in line | 0x293ad50 |
| 0x4497d60 | 1,159 | indented `OrderTypeWire` writer as a function of its own | 0x3d2b5c0 |
| 0x27634a0, 0x4215f50 | 691 | indented `Trigger` writer | 0x2598f40, 0x4497d60 |
| 0x260c1a0 | 2,242 | indented `serialize_field` of the relationships `{c, p, s}` under the constant key `R` | 0x2599c00 |
| 0x464a630, 0x465e930 | 1,150 | indented `serialize_entry::<str, BTreeSet<u64 newtype>>` | 0x4482170, 0x44d9e40, 0x45014a0; 0x38cf7b0, 0x38d01e0 |

## Method

[harness](harness) is an independently written crate (MIT) over the serde, serde_json, itoa and tikv-jemallocator sources already in this
repository. [build.sh](build.sh) builds the root binaries of [builds.tsv](builds.tsv) with their codegen-unit counts. The crate has value
types and roots; every writer is derived or published generic code. The order types follow the names, order and `into` conversion of
`src/node115-alt-trading-action-serialize` (MIT). `decimal` stands in for the separate function 0x41c57f0 (`u64 -> String`).

* ThinLTO across crates (`lto = "thin"`) puts the constructor of the raw-value error in line, as the target does.
* `p` and `s` of the relationships are skipped when they equal their default value. Their tags are then tested as bytes.
* A struct variant without fields keeps the field count an argument of `serialize_struct_variant`.
* Another caller of the `Tif` writer keeps it a function, and no root takes its address, so it receives the value itself.
* A map with u64 keys gives the u64 writer a second caller. It stays a function while the newtype writer is in line.

## Controls

* Negative, no ThinLTO across crates: `Trigger` 683 bytes (target 691), relationships 2,226 bytes (target 2,242).
* Negative, `Option::is_none` as the skip condition: 2,242 bytes, but both tag tests are eight bytes wide.
* Negative, address of the `Tif` writer taken: 1,240 bytes (target 1,244), the value is passed by reference.
* Negative, no map with u64 keys: 1,150 bytes, but the set writer calls `u64::serialize(value, writer)` with the arguments reversed.
* Corruption: `census.py --verify` flips one unmasked byte of every body and requires the comparison to fail.
* Boundary: every extent is a complete `.eh_frame` range and the equal-length `STT_FUNC` of the compiled object.
* Operands: called functions are unwind-table starts; strings, constants, the jump table and relocated data are compared.
* Two clean builds in different directories reproduce all bodies ([offline.log](offline.log)).

## Observed, inferred, unknown

* Observed: equal length and equal bytes outside relocation fields, and the callers in the table.
* Inferred: the types. That the relationships are skipped by comparison with the default follows from the width of the tag tests only;
  another condition with the same generated code is possible.
* The additional roots and records reproduce how LLVM saw this code. They do not state which other callers the node has.
* Not checked: LSDA contents, vtable entries. Relocation fields are masked; their values were not produced by a link.
* The stand-in for 0x41c57f0 is not that function; its body belongs to `RE-004-node115-wire-qty-decimal-string`.
* The compact `Trigger` writer 0x2762a10 also matches here. `RE-010-i3912-json-trigger` registered it, so it is not counted.
* Attribution: derived writers of the order types go to `action-wire`; generic instances of published crates go to `foundation` with
  `vendored-crates` as dependency.
* Still open: the indented `Order` writer 0x2893980 (715 of 761 bytes). The target copies the 16-byte `Compound` before it calls `end`.

No gate is changed.

## Reproduce

```sh
p=research/work-items/RE-008-node115-order-json-writers
d=$(mktemp -d); bash $p/build.sh $d            # rustc 1.95.0, offline, locked; a few minutes
python3 -B $p/census.py --verify --rebuild $d
python3 tools/run_tests.py --only tests/test_node115_order_json_writers.py
```

Static analysis only; the captured node was never executed.
