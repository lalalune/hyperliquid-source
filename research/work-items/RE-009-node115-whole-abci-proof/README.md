# RE-009 #3923 · ABCI state-root map dispatch on Linux x86-64 #115

Target `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `1ea8993f74015a72e62f4db038bac89fd5754044`. Static offline comparison only.

## Evidence

Change types: non-ui

Proof of change: The [map comparison](../RE-002-node115-elf-root-maps/README.md)
compared the visit VA directly. This misses every five-byte forwarding
entry. Starting from [constructor descriptors](../RE-002-node115-elf-root-constructors/records.json)
with three children and receiver size/alignment 32/8, the verifier rechecks
constructor hashes, RELATIVE method pairs and actual .eh_frame extents.
Of 180 unique visit addresses, 139 are prior map matches and 12 are short
128–141 byte entries already compared as field or enum visitors. All 27
five-byte entries lead to full Rust map matches. Two further direct maps
match when the value shares the length descriptor (0x3c57ad0) or the key
and value share one descriptor (0x3c6aad0). This is a bounded constructor
population, with no claim that it enumerates all ABCI maps.

[Layout instances](layouts.rs) and forwarding methods reuse the repository's
MIT Rust model in RE-002-node115-elf-root-maps. The temporary build replaces
only its instance list and exposes Len for the public wrappers. The model
visits deque or B-tree entries, collecting keys and values separately before
passing both lists and length to the three-child helper. Layouts are inferred
from leaf descriptors. Names such as Flag indicate storage width only.
The earlier distinct-leaf assumption fails for the two direct bodies.
All 29 bodies have exactly one match among these 21 witnesses. The match
does not identify original Rust types or prove the leaf implementations.

### Consumer and relocation evidence

[Records](records.json) give the actual entry, destination interval, hashes,
layout index, ordered edges, leaf method pairs and bindings. Each binding
is [descriptor, constructor, [[consumer FDE, LEA VA], ...]]. Focused RIP
xref leads are re-decoded from FDE starts through ends. The 41 LEAs in 25
users cover all 35 descriptors. For example, the VTG visitor 0x4719570
loads 0x6493d08 at 0x471a351. Its visit slot points to 0x451d0a0, which
jumps to 0x3c67a00. The separate 0x6494168 path via 0x451d140 reaches
0x3c56810 with the same layout but different value descriptor. LEAs prove
static bindings only. No claim of exhaustive xrefs or runtime reachability.

[Bodies](bodies.bin) contains compiler output only. For registration take
the model's offset and end minus start bytes, with its fields (offset,
ELF kind, addend). For entry != start take five bytes at forward_offset
with one R_X86_64_PLT32 at +1, addend -4 to the corresponding map symbol.
The verifier checks STT_FUNC extents, compares outside the 462 four-byte
visitor fields, then reapplies all fields and checks every byte. It checks
27 additional PLT32 jumps. GOTPCREL edges record resolved targets. The
specific slot per role is in placed(). Direct step and leaf addresses
come from target operands, constrained by compiled B-tree header offsets
and RELRO layout and method checks. Group calls bind to 0x41adc70 and
resume calls through 0x63f0a50 to the _Unwind_Resume JUMP_SLOT.
Placement is conditional on these target bindings. It is not independent
linker reproduction. Compiled step bodies, CFI and LSDA are outside the
comparison. The verifier rejects a same-layout redirect against the
expected destination, a flipped prologue and a wrong leaf displacement.

### Reconciliation and limits

[Offline output](offline.log) lists each candidate. Exclude the three
already compared bodies 0x3c51d00, 0x3c59160 and 0x3c6ae80, retaining
their forwarding entries. That leaves **26 bodies (24,719 bytes) and
27 jumps (135 bytes)** without catalogue overlap. Five jumps are outside
the mapped inventory. No registrations or gates changed.

The historical 2,485 leads include 1,990 full ABCI windows and 15 other
component windows, leaving 480 without full comparisons. Another 26
ABCI-tagged full windows lie outside those leads. This count includes
229 dependency-tagged rows alongside the 1,787 component subtotal.
Bracketing and source citations alone do not assign ownership.
The 20 distinct B-tree steps and four allocation/growth targets have
foundation windows. Five consumers listed in the log and 28 of 63 leaf
methods lack full windows. Checkpoint, block application, other indirect
calls, data ownership and unwind equivalence remain open. No module
denominator or overall identity follows from this slice.

Test results: Linux AMD64, rustc 1.95.0 (59807616e), Capstone 5.0.7,
pyelftools 0.32. From the repository root run

```sh
make doctor
make verify
p=research/work-items/RE-009-node115-whole-abci-proof
python3 -B "$p/verify.py" --catalogue >work/whole-abci-replay.log
diff -u "$p/offline.log" work/whole-abci-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The catalogue portion reports the base revision and may change after
integration. Omit --catalogue for the stable compiler and binding checks.
Use --write only to regenerate records and compiler bodies.
