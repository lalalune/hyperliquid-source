# RE-002 · Serde diagnostic formatting

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [Wave 3 matrix](../RE-002-node115-thinlto-wave3-census/w3_matrix/)
provides the locked serde_core 1.0.229 and core objects. Existing
upstream licenses apply. The [compiler bodies](source-code.bin)
and [linked output](linked-code.bin) cover ten complete FDEs.
Six add 127 previously unregistered bytes. Four replace the previous
1,356-byte compiler comparisons. No masks were applied.

| ELF start | Function | Equal before | Equal after | Fields |
| --- | --- | ---: | ---: | ---: |
| 0x5c4f100 | Debug reference | 16 | 19 | 1 |
| 0x5c4f120 | Display reference | 19 | 22 | 1 |
| 0x5c4f140 | Display reference | 16 | 19 | 1 |
| 0x5c4f160 | Write::write_fmt | 13 | 19 | 2 |
| 0x5c4f180 | Expected for str reference | 23 | 23 | 0 |
| 0x5c4f1a0 | OneOf::fmt | 335 | 393 | 16 |
| 0x5c4f330 | Buf::write_str | 61 | 70 | 3 |
| 0x5c4f380 | Unexpected::fmt | 603 | 705 | 28 |
| 0x5c4f650 | WithDecimalPoint::fmt | 163 | 188 | 8 |
| 0x5c57640 | UnitVisitor::expecting | 21 | 25 | 1 |
| Total | | 1,270 | 1,483 | 61 |

## Placement and controls

All measured bodies are excluded from witness search and address
selection. Fourteen disjoint witnesses receive no coverage credit.
Two unique Write witnesses at 0x5c4efe0 and 0x5c4f000 determine the
next nine aligned FDEs. Their vtable at 0x64c1f80 also names write_fmt.
The neighboring zero-sized visitor table at 0x64c1fb0 identifies
UnitVisitor::expecting. The two preceding Location records match
de/mod.rs at 2340:18 and format.rs at 22:12 with vendor path suffixes.

All 18 compiler dispatch entries identify the table at 0x945134.
Thirteen literal sections form one unique byte sequence. Repeated
mergeable literals use the nearest aligned copy to the unique
aligned `-inf`. The short formatter template uses a disjoint
expect_failed witness. Of 32 candidate bool formatting bodies,
one has the matching true/false literals, both Formatter::pad
edges and a GOT slot. The unsigned display slot follows from
panic_bounds_check. The signed slot uses its nearest alias to the
unsigned one. Both proximity choices are inferences. The dynamic
GLOB_DAT record supplies memcpy.

The [raw comparison](linked-comparison.json) retains all 37 PC32
and 24 GOTPCREL bindings, alternative slots, unwind records and
witness candidates. All 61 displaced bindings failed, with 64
differing bytes. Another 2,791 alternative placements failed with
8,353 differing bytes in total. All 1,483 single-byte source changes
failed or invalidated their relocation, and all ten shifted windows
failed. The comparison establishes these linked code bytes only.
The original toolchain inputs, complete data layout and exception
behavior remain open.

## Offline replay

Run from the repository root with Rust 1.95.0, Python 3.14, Capstone 5.0.7
and an offline Cargo cache for the Wave 3 lock.

```sh
set -e
p=research/work-items/RE-002-node115-json-serde-format-link
out=$(mktemp -d)
CARGO_BUILD_JOBS=3 python3 -B "$p/rebuild.py" --build-dir "$out"
python3 -B "$p/rebuild.py" --objects "$out/x86_64-unknown-linux-gnu/release/deps"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [comparison log](offline.log) covers two separate build directories.
No captured executable or probe was run.
