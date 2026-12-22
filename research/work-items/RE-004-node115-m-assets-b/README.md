# RE-004 #3908 · Assets source locations on Linux x86-64 #115

Can a linked Rust probe reproduce the entire Location and filename objects
for the eight observed asset source paths, including the distinction between
notional and wei locations with identical file-backed records?

Base bf0aa906413e5f939677e90712503e713629347f. Only input executable is
artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
All coordinates are ELF VAs. Static analysis only. New probe source is MIT.

## Issue and prior evidence

Valid remaining work on the local main snapshot. RE-004-node115-exact-float-routes
links lalalune/hyperliquid-source#3908 and RE-004-i3908-assets-relocations
identifies the assets acceptance scope. PROGRESS reports 3/4 gates.
Hosting status was not queried. RE-004-node115-assets-closure already
attributes paths and RE-004-node115-whole-assets-proof examines the PDI
collector. RE-009-node115-abci-locations covers a different path family.
At base, interval intersection against data_windows in research/data-windows.json
and research/data-windows/*.json found zero overlaps with these 152 rows.
The new evidence is the rebuilt full data family and linked pointer comparison.

## Evidence

Change types: non-ui

Test results: make doctor completed. make verify authenticated #115 then
stopped in verify_packets on the pre-existing tools/elf_index.py digest
mismatch. No changes there. Targeted replay and corruption checks passed
(offline.log). Full catalogue and suite left to integration.

Proof of change: from repository root with the #115 FDE index present, run

```sh
p=research/work-items/RE-004-node115-m-assets-b
python3 "$p/replay.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

For generation only, python3 "$p/replay.py" --emit writes the two JSON
products and probe.bin. Default replay compares all three byte for byte.
Python 3.12.3, pyelftools 0.32, Capstone 5.0.7, rustc +1.95.0
(59807616e), GNU ld 2.42. build() specifies the exact commands per
coordinate in a temporary directory under work/, equivalent to

```sh
rustc +1.95.0 --crate-name site0 --crate-type=lib -O --emit=obj l1/src/asset/pdi.rs -o site0.o
# Repeat for site1 through site26 with paths and positions in SITES.
ld -shared -o sites.so site{0..26}.o
```

## Observations

The generated crates position a caller expression at each known coordinate
using site.rs. Each emitted a complete 24-byte section with one R_X86_64_64
at offset zero to a NUL-terminated filename section. The linked probe's
exported static points to the Location which points to that filename.
Both links are R_X86_64_RELATIVE. GNU ld writes the addend into the
linked word while #115 stores zero there. Compare the unlinked Rust
section verbatim against #115 with no byte masks, then compare linked
pointer destinations by unique string placement in target .rodata.
The target must have exactly one intersecting relocation at offset zero,
type 8 with symbol zero. No target bytes are inputs to probe.bin.

27 coordinates yield 144 target records (3456 bytes) and eight complete
strings (169 bytes). records.json xref fields give FDE start, exclusive
end, LEA VA and instruction bytes. One witness per record was decoded
from its indexed FDE start. For example 0x22b3247 in [0x22b3160,0x22b3298)
references 0x64443f0 whose RELATIVE addend is 0x448f4e (asset/pdi.rs).
candidates.json is a separate coordinator shard. Equal source bodies
share offsets in probe.bin, with relocation evidence per target instance.

Every site rejected a shifted pointer, changed relocation kind and flipped
line bit. All 54 immediately consecutive pairs rejected neighbor substitution.
Six substitutions retain identical raw bodies, including impl_ntl.rs at
0x6432fa0 redirected from 0x43df4b to impl_wei.rs at 0x43f393 (both 6:1).
Resolving the addend distinguishes them.

## Inference and limits

Layout and source identity support Rust caller locations. Paths and
coordinates are observed probe inputs, not predictions of arithmetic or
of linker placement. This covers RELATIVE references to the eight exact
string starts in .data.rel.ro. A linear FDE decode supplies a reference,
not reachability, exhaustive xrefs or ownership of every caller. No vtable
is present in this family. Other tables, method targets and whole-module
identity remain open. Next check independent trait-object method slots
against rebuilt method bodies. No shared registry or gate change.
