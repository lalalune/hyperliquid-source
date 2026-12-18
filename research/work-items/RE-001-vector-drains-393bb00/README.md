# RE-001 #3906 · Vector-valued BTreeMap iterator cleanup

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Repository base 08da7a1a5ae03232d724406e5f7868e01099226f. Four complete
FDEs compared as rust-core drop glue. This resolves the iterator layouts
and separates the helper bindings of the two 290-byte instances listed
in RE-002-i3929-rust-core-drop-layouts/offline.log. No first-party or gate credit.

## Reproduce

Run from the repository root with two unused work directories. Static,
offline, no Cargo packages. The linker sink retains compiler objects only.
The independent MIT probe uses the allocator model of RE-001-node115-l1map-sampler
and adapts the two-side layout technique of RE-001-node115-foundation-drop-layouts.
The comparator adapts RE-001-market-cleanup-38ff0f0 and imports the ELF reader
and helper comparison through RE-001-map-evm-state-378eb40.

```sh
p=research/work-items/RE-001-vector-drains-393bb00
rustc +1.95.0 -Vv
c++filt --version | head -1
python3 -c 'import elftools,sys; print(sys.version.split()[0], elftools.__version__)'
sha256sum research/work-items/RE-001-node115-l1map-sampler/jem.rs research/work-items/RE-001-node115-foundation-drop-layouts/probe/node.rs research/work-items/RE-001-map-evm-state-378eb40/census.py
bash "$p/build.sh" drain-a
bash "$p/build.sh" drain-b
python3 -B "$p/census.py" work/drain-a work/drain-b
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The initial capture used i27/one and i27/two and added --write to census.py.
Initial registration only used `python3 -B "$p/register.py"` then `make catalogue`.
See offline.log for tool versions, hashes and replay.

## Evidence

ELF VAs, exclusive ends from .eh_frame. The caller column gives one direct
call per body with a stack iterator passed in rdi. census.json records its
bytes, enclosing FDE, full target bodies, unlinked operand symbols and
destinations, helper hashes and exception records. bodies.bin holds the four
complete object functions in table order.

| VA range | Caller site | dying_next | Vector stride | Raw equal | Equal outside fields |
| --- | --- | --- | ---: | ---: | ---: |
| 393bb00..393bc8b | 39326c6 | 390b5b0 | 648 | 383/395 | 383/383 |
| 393bd90..393bf1b | 44e00d6 | 3905a40 | 632 | 383/395 | 383/383 |
| 393dc20..393dd42 | 392f776 | 390ae50 | 328 | 252/290 | 250/250 |
| 393f740..393f862 | 3932b56 | 3904b80 | 352 | 252/290 | 250/250 |

The first pair reads 24-byte vector headers at node +184 or +96 plus
24 times the index. Zero length skips the row loop. Each row visits two
288-byte regions, releasing a 32-byte-element buffer at +184 then checking
the tag at +48 before a second buffer at +88. Tag 2 skips that buffer.
Each optional capacity skips both the high-bit sentinel and zero. Outer
capacity zero skips the final free. The second pair reads headers at node
+8 and visits payloads at row +16. A throwing cleanup continues at the next
row, frees storage, drains the remaining iterator via 38f3d50 or 38f5400,
then resumes unwinding. These offsets support the representative Rust
layouts. Key identities, inert fields, original type names and the use of
UnsafeCell as a niche barrier are inferences.

## Implementation and comparison

rustc 1.95.0, ThinLTO, two codegen units. All four monomorphizations coexist
in each build. Two builds agree on the retained records. Zero raw-identical
functions, four relocation-qualified, zero unmatched of these four.
1,270/1,370 raw bytes agree and 1,266/1,266 outside 26 disjoint four-byte
PLT32 or GOTPCREL fields with addend -4. Each displacement must resolve to
the specified destination. Both 76-byte FDEs lack LSDA and both 80-byte
FDEs have matching 44-byte LSDA data. Range, augmentation length and CFI
agree, excluding placement of the CIE reference, code and LSDA pointers.

All four 938-byte dying_next bodies and two 276-byte DropGuards also
agree outside relocations. Their operands include the same navigate.rs
locations at 600:48 and 198:39 in the tree helpers. Existing helper windows
are excluded from totals. GOT entries for deallocation and panic functions
are checked via relative relocations, and _Unwind_Resume via PLT import.
Checks reject swapping each pair's distinct call targets, changing a bit
at each byte, shifting by one byte and either one-byte length error.
Inlining the opaque payload boundary produces 305 rather than 290 bytes
for both Row instances.

## Results and limitations

The 6-byte payload adapters stand for unresolved calls to 3d8e910
(4,365 bytes) and 3d85960 (748 bytes). Only their call sites are matched.
No vtable loads occur in the four bodies. Indirect dispatch within payloads,
allocator and panic implementations, CIE/personality identity, linked layout,
other unwind records, runtime effects and whole-node identity remain open.
Next trace the four-way dispatch and indirect cleanup inside 3d85960 with
its owning lane.
