# RE-008 #3928 · Partial: pretty JSON writers of text, tag, link and float maps

Target: Linux x86-64 node #115,
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Question: which key and value types, and which second callers, make published serde_json 1.0.154 `PrettyFormatter` code over
`&mut Vec<u8>` equal to further uncompared map writers? This continues
[RE-008-node115-pretty-state-rows](../RE-008-node115-pretty-state-rows/README.md).

## Result

**6 functions, 9,128 bytes are equal to #115 outside relocation fields.** None was registered before. Extents, relocations and operand
counts are in [census.json](census.json); the bodies are in [bodies.bin](bodies.bin).

| start | bytes | body | caller seen in the target |
| --- | ---: | --- | --- |
| 0x460c480 | 2,729 | `collect_seq` of the map u64 newtype to `Vec<f64>` | map entry 0x4646af0 |
| 0x255ada0 | 2,104 | `collect_seq` of the map `String` to optional text newtype | 0x261b8b0, 0x2833360 |
| 0x2565840 | 1,860 | `collect_seq` of the map text newtype to template type name | 0x2d56bd0 |
| 0x25a50d0, 0x4658490 | 913 | `serialize_entry::<str, _>` of the struct with the one field `user_to_staking_link2` | `serialize_field` 0x2ce55d0, 0x3d2c150 |
| 0x2609d70 | 609 | `serialize_element` of a template type name, seven unit variants | 0x2565840, 0x2579490 |

## Method

[harness](harness) is an independently written crate (MIT) over the serde, serde_json and itoa sources already in this repository;
[build.sh](build.sh) builds its two binaries with four codegen units. It has only value types and roots: each writer is the published
generic code. Module sizes are arranged as in the previous packet. New here:

* The map builds its iterator in one `match` and passes it on as one value (`Rows`). The entry of the link struct then
  stores the iterator once behind both arms, as the target does.
* An element writer that is private to the unit takes its argument by value: LLVM promotes the reference, and the load moves before the
  separator is written. The address of `serialize_element::<&f64>` is taken, so this does not happen for the floats; the target also
  loads each float behind the separator.
* The opposite holds for text keys and template types: two maps share one element writer and nobody takes its address. The target
  passes the promoted argument, and 0x2609d70 has two map writers as callers.
* Text newtypes live in the large module, so their pointer and length are read where they are written, not at the head of the row.

## Controls

* Negative, map iterator returned by `iter()`: the link struct entry is 929 bytes (target 913).
* Negative, no address of `serialize_element::<&f64>`: the float map is 2,745 bytes. Only the place of one load and its spill differ.
* Negative, key `String` instead of the newtype: the template map is 1,844 bytes (target 1,860).
* Negative, the address of the text element writer taken: the optional text map is 2,088 bytes; with a newtype key it is 2,173 bytes.
* Negative, a third root that calls the template type writer: the element writer is 382 bytes and calls it (target 609).
* Corruption: `census.py --verify` flips one unmasked byte of every body and requires the comparison to fail.
* Boundary: every extent is a complete `.eh_frame` range and the equal-length `STT_FUNC` of the compiled object.
* Operands: called functions are unwind-table starts; strings, constants, the jump table and relocated data are compared.
* Two clean builds in different directories reproduce all bodies ([offline.log](offline.log)).

## Observed, inferred, unknown

* Observed: equal length and equal bytes outside relocation fields; the names `dateTime`, `date`, `string`, `shortString`, `hlPerp`,
  `uInt`, `uDecimal` and their order in the jump table; the key `user_to_staking_link2`; the callers in the table.
* Inferred: the types. `Name`, `N64`, `TemplateType` and `StakingLinks` are my names. The meaning of the float map and of the
  optional text map is not established.
* The additional roots reproduce how LLVM saw this code. They do not state which other callers the node has.
* Not checked: LSDA contents, vtable entries. Relocation fields are masked; their values were not produced by a link.
* Attribution: generic instances of published crates, credited to `foundation` with `vendored-crates` as dependency.
* Still open, nearest body of this harness family: 0x460d6b0 margin tiers (1,849 of 1,834), 0x260c1a0 order relationships (2,132 of
  2,242), 0x465d1a0 and 0x509da40 float pair (1,163 of 1,238), 0x258da70 and 0x5065d40 u64 queue (1,661 of 1,653).

No gate is changed.

## Reproduce

```sh
p=research/work-items/RE-008-node115-pretty-state-texts
d=$(mktemp -d); bash $p/build.sh $d            # rustc 1.95.0, offline, locked; under a minute
python3 -B $p/census.py --verify --rebuild $d
python3 tools/run_tests.py --only tests/test_node115_pretty_state_texts.py
```

Static analysis only; the captured node was never executed.
