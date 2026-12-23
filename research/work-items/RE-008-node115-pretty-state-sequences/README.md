# RE-008 #3928 · Partial: pretty JSON writers of the margin tier table, u64 rings and the float pair

Target: Linux x86-64 node #115,
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Question: how do the element types write themselves, so that published serde_json 1.0.154 `PrettyFormatter` code over `&mut Vec<u8>`
becomes equal to four more uncompared writers? This continues
[RE-008-node115-pretty-state-texts](../RE-008-node115-pretty-state-texts/README.md), which lists them as near misses.

## Result

**6 functions, 8,493 bytes are equal to #115 outside relocation fields.** None was registered before. Extents, relocations and operand
counts are in [census.json](census.json); the bodies are in [bodies.bin](bodies.bin).

| start | bytes | body | caller seen in the target |
| --- | ---: | --- | --- |
| 0x460d6b0 | 1,834 | `collect_seq` of a vector of `{lowerBound: u64, maxLeverage: u8 newtype}` | 0x469d0c0 |
| 0x469d0c0 | 877 | struct `{description, marginTiers}` | 0x4595d00, 0x4727630 |
| 0x258da70, 0x5065d40 | 1,653 | `collect_seq` of a ring of u64 newtypes, by reference | map writers 0x254f380, 0x5015d70 |
| 0x465d1a0, 0x509da40 | 1,238 | `serialize_entry::<str, _>` of a float written as the pair `[value, 0]` | `serialize_field` 0x44f40c0, 0x5b66b70 |

## Method

[harness](harness) is an independently written crate (MIT) over the serde, serde_json and itoa sources already in this repository;
[build.sh](build.sh) builds it with four codegen units. It has only value types and roots: each writer is the published generic code.
The modules are sized as in the previous packets. New here:

* The leverage and the description are newtypes whose writer passes `self.0` on, compiled in the large module of value types. The value is
  then loaded where it is written, before the serializer pointer is reloaded.
* The ring is iterated through its own `IntoIterator` in the large module. The emptiness test then compares byte offsets of the two
  slices, as the target does.
* The zero of the float pair is a u64 newtype. It is written through itoa in line instead of through the shared u64 writer.

## Controls

* Negative, derived newtype for the leverage: 1,834 bytes as in the target, but the load of the value and of the serializer pointer
  change places.
* Negative, plain u8: 1,789 or 1,887 bytes, depending on the other u64 users.
* Negative, plain `String` description: 885 bytes (target 877), pointer and length are loaded before the key is written.
* Negative, `&VecDeque<_>` instead of the ring type: 1,621 bytes (target 1,653), the emptiness test counts elements.
* Negative, plain u64 zero: 1,213 bytes or less (target 1,238).
* Corruption: `census.py --verify` flips one unmasked byte of every body and requires the comparison to fail.
* Boundary: every extent is a complete `.eh_frame` range and the equal-length `STT_FUNC` of the compiled object.
* Operands: called functions are unwind-table starts; strings, constants and relocated data are compared.
* Two clean builds in different directories reproduce all bodies ([offline.log](offline.log)).

## Observed, inferred, unknown

* Observed: equal length and equal bytes outside relocation fields, the keys `lowerBound`, `maxLeverage`, `description`, `marginTiers`,
  and the callers in the table.
* Inferred: the types. `RawMarginTable` and `MarginTier` follow strings of the node, the other names are mine. That the
  ring has an own `IntoIterator` is inferred from the generated code only.
* The same float pair is 1,126 bytes at 0x25939d0
  ([RE-008-node115-pretty-state-writers](../RE-008-node115-pretty-state-writers/README.md)); there the zero goes through the shared u64 writer.
* The additional roots reproduce how LLVM saw this code. They do not state which other callers the node has.
* Not checked: LSDA contents, vtable entries. Relocation fields are masked; their values were not produced by a link.
* Attribution: generic instances of published crates, credited to `foundation` with `vendored-crates` as dependency.
* Still open: 0x260c1a0, `serialize_field` of the order relationships `{c, p, s}` under the constant key `R` (2,226 of 2,242). Two
  things differ: the target tests the tags of `p` and `s` as bytes, and the constructor of the raw-value error is in line there.

No gate is changed.

## Reproduce

```sh
p=research/work-items/RE-008-node115-pretty-state-sequences
d=$(mktemp -d); bash $p/build.sh $d            # rustc 1.95.0, offline, locked; under a minute
python3 -B $p/census.py --verify --rebuild $d
python3 tools/run_tests.py --only tests/test_node115_pretty_state_sequences.py
```

Static analysis only; the captured node was never executed.
