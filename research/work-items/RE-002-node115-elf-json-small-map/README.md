# RE-002 #3929 · Rebuild the JSON reader of the 64-entry pair map

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
RR-04. About 4.8 MB of unmatched functions contain serde_json's inlined
whitespace loop. Which source type is behind the largest repeated shape,
and can its whole call graph be rebuilt from source?

## Evidence

Change types: non-ui

Proof of change: [The map](small_map/src/build.rs) and
[its reader](small_map/src/de.rs) are independent Rust on the vendored
serde_json 1.0.154. [Replay](replay.py) matches 487 complete FDEs,
520,568 bytes, of which 477,060 are equal before placement. All 473,640
bytes outside relocation fields agree. Another 122 FDEs of std and
serde_json that these call match as well and are kept as support.

| Function | Matched | Reached, still open |
| --- | ---: | ---: |
| `SmallMap::deserialize` | 242 | 0 |
| `MapVisitor::visit_seq` | 73 | 169 |
| `MapVisitor::visit_map` | 11 | 231 |
| `MapVisitor::expecting` | 2 | 0 |
| `build` | 19 | 54 |
| Drop of `Result<SmallMap, Error>` | 92 | 150 |
| `VecDeque` and `BTreeMap` code for the pairs | 48 | 105 |

The type is a map with two forms. Up to 64 entries it is a `VecDeque` of
pairs, sorted by key and shrunk to fit. Above that it is a `BTreeMap`. JSON
may give it as an object or as a list of pairs. Both readers collect a
`Vec`, sort it stably, and fail with `duplicate key` if two neighbours have
the same key. The expected-type text is `a map or a sequence of tuples`.
The type name is not in the binary; `SmallMap` is ours.

How the match is constrained:

* A root must load the vtable of the visitor whose `expecting` prints that
  text. Every other function must be called by a matched function, in the
  same role. No address had two roles and no map function fits two models.
* String constants, 244 switch tables and vtable sizes are compared with the
  target. The 1,240 panic locations only have to lie in RELRO. Their paths
  are not compared.
* The reader depends only on the pair size and on what has to be dropped.
  So [37 models](models.rs) cover 242 instances. Keys and values are
  stand-ins for size, alignment and drop. They do not identify the types.

Crate layout that the code requires: `sort` and `grow_one` are called through
the GOT. rustc shares such generics only from an upstream crate that uses the
same pair type, so [a crate of types](pairs/src/lib.rs) lies between the map
and its reader. Every map has two readers, one in each of two later crates.
In one of them the `io::Error` drop takes the error by value, in the other by
reference, hence two builds.

[Records](records.json) hold the models, matched FDEs and the open functions
per role. Offsets in [bodies.bin](bodies.bin) are cumulative body lengths.
All addresses are ELF VAs. No captured code was run. LSDAs are not compared.

Open: 72 more readers of the same text have another stack layout or extra
locals. Object readers and constructors depend on the real key and value
types. For 20-byte keys `build` (0x3cbef40) differs only in five moves that
use the integer instead of the float form. No gate change.

Test results: [Offline tests](offline.log) flip unmasked bytes of every
model, shift every checked operand, and change each constant, switch entry and
vtable size. Rust tests read objects and lists, duplicates, wrong types,
and 64 and 65 entries.

Runtime logs: [Compilation and replay](offline.log) on Linux x86-64
with rustc 1.95.0, Python 3.12.3 and pyelftools 0.33. Only synthetic
Rust tests ran.

## Reproduce from repository root

```bash
p=research/work-items/RE-002-node115-elf-json-small-map
for d in work/json-{a,b}; do bash "$p/build.sh" "$d"; done
cargo +1.95.0 test --offline --locked --manifest-path "$p/Cargo.toml" -p small_map --target-dir work/json-test
python3 -B "$p/replay.py" work/json-{a,b}
python3 -B -m unittest -v tests/test_elf_json_small_map_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Pass --write with both builds to regenerate the records and bodies.
Replay without build arguments checks the retained object bodies.
