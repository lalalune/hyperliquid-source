# RE-001 #3906 · Signed keys and the two drops in a 136-byte row

Foundation, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree c983beceb2 with the lane's nested-rows and formatted-entries
packets. The question is whether one compiled layout accounts for the
constructor, its duplicate rejection loop and the cleanup on both storage
paths. Only 0x4db2b80 is submitted. No gate change.

## Evidence

The .text FDE [0x4db2b80, 0x4db2d95) occupies file offsets
[0x4db1b80, 0x4db1d95). Direct E8 calls occur at 0x5980f7f,
0x5992197 and 0x599a863 in FDEs starting at 0x5980c10, 0x5991f00
and 0x599a5d0. These are checked instruction boundaries, with no
claim to all callers. See [offline.log](offline.log) for the bytes,
ELF slot addends and decoded destinations and [census.json](census.json)
for extents, hashes, compiler symbols and exception metadata.

At 0x4db2ce9 the sort changes at length 21. The short path calls
0x53e67a0. Its compare at 0x53e6871 uses a signed JGE at 0x53e6879
on words separated by 0x88. At 0x4db2bcc the parent compares adjacent
first words for equality. A repeat writes 0x8000000000000001 and
calls 0x5b10a50 for each row, including a second loop at 0x4db2d50
if cleanup unwinds. The length check at 0x4db2c1d directs lengths
above 64 to 0x5162470. The small path calls 0x5805940 with zero.

The row drop branches on the word at +88. One path advances the
tree iterator through 0x51da3a0. The other scales capacity by 24 at
0x5b10aac..0x5b10ab4. Both then check +56 and free +64 with size
capacity times 32 at 0x5b10b00, also on unwind at 0x5b10b2f.

## Implementation and comparison

[rows.rs](rows.rs) uses the constructor from RE-001-node115-alt-l1map-bulk
and the L1Map implementation from RE-001-node115-alt-l1map-insert.
The inferred layout has an i64 key and a value containing a map of
24-byte pairs and a deque of 32-byte elements. The field order models
map destruction before deque destruction despite the lower deque offset.
The other fields model storage only. The tuple shape draws on the
RE-002-node115-sysroot-residual-census rsc6_nearhit_k layout probes.
Actual types, domain and ownership of the payload remain unknown.

Two fresh ThinLTO builds give the same raw object section and comparison
records. Of 533 bytes, 484 agree raw and 477/477 agree outside 14
four-byte R_X86_64_PLT32 or R_X86_64_GOTPCREL fields. Every field
must have addend -4, zero object bytes and the expected linked destination.
The replay checks call or load encoding, ELF relative relocations, imports,
the resume PLT stub, the CFI program allowing only final zero padding,
personality slot, and all 60 LSDA bytes. It rejects truncation, extension,
and a one-bit change at every byte position, including displacements.

The constructor at 0x4db5310 passes with its own operands but fails
the same-destination check. Its tree builder is 0x5166bc0, long sort
slot 0x64e8558 and cleanup pair 0x4deeff0 and 0x4df0580. The submitted
body uses 0x5162470, 0x64e8490, 0x4deda60 and 0x4defad0.
No credit for the second constructor.

Of 20 helper addresses traced in this build, 14 qualify. After grouping
0x57d96a0 with 0x5b10a50 and 0x51b8360 and 0x5b142e0 with 0x4deda60,
the 11 distinct comparisons give 2618/2836 raw and 2584/2584 outside
63 fields. Both insertion-sort symbols reaching 0x53e67a0 are checked.
No additional helper windows are registered.

## Reproduce

From the repo root on x86-64 Linux with Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33 and rustc 1.95.0 (59807616e, LLVM 22.1.2):

```sh
p=research/work-items/RE-001-node115-l1map-signed-rows
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/census.py"
python3 -B "$p/register.py"
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

The log gives exact rustc flags. Direct rustc uses the sysroot, 16 codegen
units, opt-level 3, overflow checks and the compile-only allocator driver
from RE-001-node115-l1map-composite-rows. No Cargo graph or captured
execution. Only the Rust tests run, including signed extrema, both inner
map variants, lengths 0, 1, 2, 20, 21, 64, 65 and repeated keys.
To regenerate the packet use census.py --write. For initial registration
on a tree without this entry use register.py --write then make catalogue.

## Results and limitations

Omitting the inner tree iterator drop reference produces 462 bytes.
Selecting 20-byte deque elements retains the exact 533-byte constructor
but changes the row drop from 243 to 251 bytes. This isolates the
stride evidence to the helper.

Six helper comparisons remain open. Source/target sizes are 958/938
for 0x51da3a0, 252/233 for 0x5963650, 4178/2677 for 0x4ccc300 and
242/305 for both long sorts at 0x36f1710 and 0x36f86a0. The 198-byte
0x59ce610 matches 171 bytes raw. At +41 the target adds eight to RDI
before incrementing R12. The build increments R12 and pads. Neither
call-role checks nor equal code at one level establish recursive closure.
Allocator internals, deeper data and vtables, final placement and whole
ELF identity remain open. Next test whether outlining the value drop
at 0x5946f70 explains the +8 adjustment in the iterator.
