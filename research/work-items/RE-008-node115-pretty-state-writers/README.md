# RE-008 #3928 · Partial: pretty JSON writers of node state values

Target: Linux x86-64 node #115,
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Question: which value types and which call structure make published serde_json 1.0.154 `PrettyFormatter` code over
`&mut Vec<u8>` equal to the uncompared state writers of the node?

## Result

**12 functions, 14,713 bytes are equal to #115 outside relocation fields.** None was registered before. Extents, relocations
and operand counts are in [census.json](census.json); the compiled bodies are in [bodies.bin](bodies.bin).

| start | bytes | body | caller seen in the target |
| --- | ---: | --- | --- |
| 0x50a44d0 | 2,727 | `<serde_json::Value as Serialize>::serialize` | 0x50de520 (uncompared) |
| 0x50823d0 | 1,575 | `serialize_entry::<str, BTreeSet<Ipv4Addr>>` | `GossipConfigInner` writer 0x56461f0, key `root_node_ips` |
| 0x259af40, 0x4651ea0, 0x5089c90 | 1,213 | `serialize_entry::<str, Option<(u64, bool)>>` | `serialize_field` 0x2ce5d00 |
| 0x25939d0 | 1,126 | `serialize_entry::<str, _>` of a float written as the pair `[value, 0]` | `serialize_field` 0x282d660 |
| 0x466eb40, 0x50a1fe0 | 1,065 | `<BTreeSet<newtype of u64> as Serialize>::serialize` | 0x461bc20, 0x466e060 |
| 0x25b05c0, 0x50885a0 | 887 | `serialize_entry::<str, VecDeque<(time, 64-byte record)>>` | |
| 0x25a5750, 0x506c930 | 871 | `serialize_entry::<str, VecDeque<(time, 24-byte record)>>` | |

The five-unit build of `psw_rows` also reproduces 0x2531640 (1,870 bytes, map of 20-byte address to `BTreeSet<u64>`).
[RE-002-i3929-json-collect-seq-p10](../RE-002-i3929-json-collect-seq-p10/README.md) registered it first, so it is not
counted here.

## Method

[harness](harness) is an independently written crate (MIT) over the serde, serde_json and itoa sources already in this
repository; [build.sh](build.sh) builds it. The crate has only roots and value types: each writer is the published generic code.
What the matches needed:

* `lto = false`. The target reaches non-generic functions of other crates (`zmij`, serde_json errors) through the GOT. Fat or thin LTO
  over all crates makes these direct calls.
* A second large codegen unit for `alloc::vec` ([filler.rs](harness/src/filler.rs)). `Vec::<u8>::extend_from_slice` must
  not share the writers' unit, but the `VecDeque` iterator adapters must.
* Two callers for each map writer and none for the address of the inner set writer. If the set writer's address is taken, its
  body moves behind a 14-byte shim and the arguments arrive in the other order (1,870 and 1,065 bytes, 6 and 10 instructions differ).
* serde_json features `raw_value`, `unbounded_depth`, `preserve_order` (the `Value` map entries are 0x68 bytes apart).

## Controls

* Codegen units 1, 2, 3, 4, 5, 6, 7, 8 and 16 were built. `Option<(u64, bool)>` and the float pair match from 2 up with a map
  root set; `Value` and the deques need 2 to 4; the set writer needs 5 to 7; `root_node_ips` only appeared with 4. The counts say how LLVM
  saw this crate. They do not state the node's own setting.
* Negative: the same `collect_seq` with a fallible 24-byte value is 1,886 bytes, with a set of newtypes also 1,886.
* Overlap: `census.py` refuses extents that another packet registers. Operand check: called functions are unwind-table starts;
  strings, constants, jump tables and relocated data are compared.
* Corruption: `census.py --verify` flips one unmasked byte of every body and requires the comparison to fail.
* Boundary: every extent is a complete `.eh_frame` range and the equal-length `STT_FUNC` of the compiled object.
* Two builds in different directories reproduce all bodies ([offline.log](offline.log)).

## Observed, inferred, unknown

* Observed: equal length and equal bytes outside relocation fields, and the callers in the table.
* Inferred: the value types. Only layout and written form are observable: `Time`, `OraclePxs`, `EthEventId`, `Half` and `N64` are my names.
  The two deque writers pin the row strides (40 and 80 bytes) and the call to a separate row loop, not the row fields.
* Not credited: the row loops themselves (0x25fabc0, 0x25fb0f0, 0x50f4e10, 0x50f58a0, 1,323 bytes; mine is 1,278).
* Not checked: LSDA contents, vtable entries. Relocation fields are masked; their values were not produced by a link.
* Attribution: generic instances of published crates, credited to `foundation` with `vendored-crates` as dependency.
* Still open, nearest body of this harness: 0x25bc6c0 (1,331 of 1,331, the target also returns zero), 0x255ada0 (2,104 of 2,104,
  one load is hoisted here), 0x501c570 and 0x505b1f0 (1,968 of 1,872), 0x45f70d0 and 0x5042f80 (2,686 of 2,846),
  0x2565840 (1,835 of 1,860), 0x2609d70 (520 of 609).

No gate is changed.

## Reproduce

```sh
p=research/work-items/RE-008-node115-pretty-state-writers
d=$(mktemp -d); bash $p/build.sh $d            # rustc 1.95.0, offline, locked; under a minute
python3 -B $p/census.py --verify --rebuild $d
python3 tools/run_tests.py --only tests/test_node115_pretty_state_writers.py
```

Static analysis only; the captured node was never executed.
