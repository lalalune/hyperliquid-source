# RE-001 #3914 · Float Debug and numeric dispatch

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Review base `cf51c042c7`.
Checks the existing window at the inclusive upper boundary
`0x44db400..0x44db528`. No new ranges or gate changes.

## Observations

The tuple formatter passes five bytes from `0x7d3305` and calls
`0x46dc810` in the plain and alternate branches. The callee dereferences
a pointer to load a double. It uses a two-lane sign mask at `0x450180`,
the upper comparison constant 1e16 at `0x459298` and 1e-4 at `0x459b50`.
The last RIP-relative field has a trailing comparison predicate byte.
Ignoring that byte would select `0x459b4f`.

| Tail target | Size | Matched Rust helper |
| --- | ---: | --- |
| 0x167c040 | 798 | float_to_decimal_common_shortest for f64 |
| 0x167bc20 | 1049 | float_to_decimal_common_exact for f64 |
| 0x167c360 | 967 | float_to_exponential_common_shortest for f64 |

A small direct derive over f64 inlined the field formatter into a 575-byte
reference function. Giving the borrowed scalar its own non-inlined Debug
implementation reproduces the separate 296-byte outer and 127-byte inner
bodies. This is an independent way to recover the observed call boundary.
The original type definitions and inlining attributes are unknown.

## Evidence

Change types: non-ui

Test results: Run with Python 3.12.3, GNU binutils 2.42 and rustc 1.95.0
(59807616e) from the repository root. The probe uses only std and is
never executed. Only compilation and static inspection are required.

```sh
d=research/work-items/RE-001-node115-l1shared-high-float
python3 -B "$d/verify.py"
python3 -B -O -m unittest -v tests/test_l1_shared_high_float_115.py
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Proof of change: Two isolated ThinLTO builds agree on the original object
section, linked code and comparison records. body.bin contains that
unmodified object section. It matches **266/296 raw and 264/264
non-relocation bytes**. The 20 additional equal bytes in the historical placed
comparison are excluded here. As requested in the review of #11409,
this packet preserves the registry source and its prior candidate.
The original census stays linked as attribution evidence. The six PC32
and two PLT32 fields are checked in the object and linked ELF. The node
has no static text relocation records. Instruction forms establish the
field kinds, and the verifier decodes both sides. It checks every text
and length, the PadAdapter header and three Write callbacks, and all
six inner references. All seven helper bodies match outside their own
emitted relocations. None receives additional credit.

Runtime logs: [offline.log](offline.log) and [records.json](records.json)
retain raw differences, both sets of destinations and results of 28
corruption controls. The exact rounding behavior of the conversion
routines, their transitive references, caller-supplied writers and
unwind metadata remain open.
