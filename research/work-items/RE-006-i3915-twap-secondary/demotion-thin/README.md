# RE-006 #3915 · Joint TWAP removal and tree demotion

Orderbook, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 2f8d76b6c0413068a1c5ed87a4994acdc11a8db7. MIT. Static observation
and Rust layout inference. Can the same Rust build that removes a TWAP
also reproduce the collector it calls when the tree becomes small?

## Reproduce

Run from the repository root with Python 3.12.3, Capstone 5.0.7,
pyelftools 0.32 (optionally installed in work/elf3915) and rustc 1.95.0.

```sh
mkdir -p work
d=research/work-items/RE-006-i3915-twap-secondary
PYTHONPATH=work/elf3915:$d/ring-call-closure:$d/removal-unwind python3 -Bu "$d/demotion-thin/compare.py"
(cd "$d/demotion-thin" && sha256sum -c MANIFEST.sha256)
```

Use --write to regenerate comparison.json. The script pins the parent's
secondary.rs and its MIT mymap.rs by digest. It adds a main taking the
address of take through black_box to retain the call graph. Two clean
object-only binary-crate builds use edition 2024, ThinLTO, 16 codegen
units, -O, overflow checks, v0 symbols and save-temps. No Cargo, node
execution or final link. The six tests use a separate host test build.

## Evidence

ELF VA, exclusive ends from .eh_frame. See [comparison.json](comparison.json)
for complete ranges, target and unplaced bytes, raw differences, compiler
symbols, relocation tuples in destination order, GOT addends and LSDA bytes.
The [incoming callers](../ring-call-closure/README.md) distinguish secondary
and live indices. This comparison starts at their inner removals.

| Removal | Collector call VA | Collector | Cursor |
|---|---|---|---|
| 0x4ddcd70 | 0x4ddcf92 | 0x5b90180..0x5b904a1 | 0x51e11e0 |
| 0x4ddbc50 | 0x4ddbe72 | 0x5b82600..0x5b82921 | 0x51e11e0 |
| 0x4dde450 | 0x4dde6b7 | 0x5b80b40..0x5b80e91 | 0x51e78c0 |
| 0x4ddfa30 | 0x4ddfc97 | 0x5b91300..0x5b91651 | 0x51e78c0 |

After the tree removal at +39, 4d8b7e18 loads the resulting count
from map+24. At +0x17a (secondary) or +0x1bf (live), the map tag
is compared to 0x8000000000000000. The sequence 4983ff200f92c120c1
combines unsigned count below 32 with tag equality. No success test
intervenes. A miss can therefore convert a small tree too. The code
clears the old root and count before collecting. The same compiler
cursor symbol appears in each removal and all five cursor calls in
its collector. Both layouts share the reserve destination 0x5963a10.

## Implementation and comparison

The [rlib build](../ring-call-closure/offline.log) missed 233 secondary
and 218 live collector bytes per body outside relocation fields. Its
[first protected ranges](../removal-unwind/README.md) were three bytes
too long. This build matches all four 64-byte collector exception tables
and all four 24-byte removal tables, including call positions. Multiple
build options changed together. No single flag attribution is implied.

Across these eight full functions 6,508/6,776 bytes match raw. All
6,776 match after placing 56 PLT32 and 24 GOTPCREL operands using
target destination minus four minus field VA. No masks. The four GOT
slots have RELATIVE addends at FDE starts. Their roles follow compiler
symbols. Every single-byte low-bit flip and every destination shifted
by eight bytes breaks equality. [offline.log](offline.log) records both
builds and the host tests. [boundary.rs](boundary.rs) tests both layouts
at initial counts 0, 1, 31, 32, 33 and 64 with every hit and two misses,
checking the return, representation, sorted keys and all payload fields.

## Results and limitations

The foundation rows already cover these extents independently. This
connects the collectors to the removal symbols. Request no registrations
or gate change. Cursor bodies still differ at 770 and 771 non-field
bytes, preserved under excluded. No closure of tree removal, allocation,
reserve, unwind implementations, vtables, full tracker or ELF. Next
isolate the cursor epilogue ordering with these same Rust record types.
