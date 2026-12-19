# RE-001 #3929 — ABCI leaf method forwarding and packed-time initialization

Linux x86-64 hl-node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 8601f56194. Static analysis only. ABCI allocation. No gate request.

## Evidence

In RE-001-node115-fde-residual-ledger-s3 the empty-attribution interval
[0x3d05200, 0x508dce0) contains 36 six-byte extents. Two already belong
to anyhow Debug (0x474ab60 and 0x4ece870). The other 34 each have
one instruction, FF 25 followed by a signed RIP displacement. There
are 174 incoming RELATIVE references to these starts, 164 at method
positions in 112 distinct .data.rel.ro descriptors and ten in .got.
The outgoing jumps use 14 slots for 12 distinct destination FDEs.
All addresses are ELF VAs. offline.log gives all exclusive bounds,
destinations and raw agreement. census.json retains the bytes, operand
fields, exact symbol names, frame programs and every descriptor path.

The vtable model in forward.rs emits a visit method at +24 and fresh
at +32. The resolver follows each target entry through at most one
jump. The size and alignment words at +8 and +16 agree with the Rust
vtables for all 112 descriptors across eleven receiver layouts.

| Method | Forwarders | Destination VAs |
| --- | ---: | --- |
| Fresh buffered leaf | 18 | 14196d0, 1419a60, 141a020 |
| Eight-byte writer | 6 | 14199b0, 141b3c0 |
| Four-byte writer | 4 | 1419c90, 141b470 |
| Fixed array | 4 | 141ba80 (16), 141b9b0 (20), 141bb50 (32) |
| Byte | 1 | 141b700 |
| Packed time | 1 | 141b1e0 |

For example, 0x64778e0 is 16/1 and selects 0x3d1af10 via +24 and
0x3d1af00 via +32. Slots 0x64df5d8 and 0x64df4f8 lead to 0x141ba80
and 0x141a020. In contrast 0x43025f0 serves 20 descriptors of size
20 and three of size 16. Thus constructor sharing alone cannot type
the receiver. The child checks replay the stored compiler bytes and
masks in RE-001-node115-abci-buffered-leaves and
RE-001-node115-abci-leaf-constructors for all twelve destinations.
These comparisons and the state-root descriptor paths in
RE-009-node115-root-packed12-captures support ABCI ownership.
Storage can consume the same methods.

All twelve 12/4 descriptors, including 0x64a8368, pair 0x3d5e950
through 0x64df5a0 with the direct constructor 0x3d5e820..0x3d5e94a.
The latter allocates 0x798 bytes via 0x64df480 and calls the BLAKE3
platform detector via 0x64df488. Loads at 0x3d5e86d and 0x3d5e87c
read the two halves of the IV at 0x457ae0. At 0x3d5e8e0 the capacity
is 32768. The call at 0x3d5e8e5 enters 0x141ad30, followed by a
0x798-byte memcpy, pointer store at +8 and high-bit-only leaf tag
at +0. The allocation error goes through 0x64df490. The landing
pad at 0x3d5e92f frees the box and resumes unwinding. LSDA VA 0x306038.
The 116-byte buffer helper also matches (100/116 raw, 100/100 stable)
and already has a window. No second credit.

## Implementation and comparison

The two-crate boundary to the existing writer and constructor probes
keeps the Leaf trait methods out of line. The separate clock.rs uses
SnapshotRoot and retains the variable-capacity BufWriter call. Rust
1.95.0 59807616e, checked overflow, opt-level 3, one unit for the
forwarding library and 16 with ThinLTO for the constructor. The latter
saves objects with a no-op linker. The allocator comes from the existing
constructor probe module. A trial with a crate-root allocator instead
produced 306 bytes and a 0xf78 stack reservation versus the target
298 and 0xf18. The inlined buffer construction in the earlier packet
produces 552 bytes. These are probe choices, not recovered build flags.

Two clean builds agree on forward.o and the ten retained clock and
BLAKE3 objects. There are 35 disjoint relocation-qualified FDEs,
zero raw-equal and zero unmatched among those selected. Of 502 bytes,
330 agree raw and 330/330 outside 43 four-byte compiler RELA fields.
The 34 jumps share one unlinked six-byte sequence stored once,
with distinct symbols and destination checks. The other body starts
at offset six. No placement credit. Each jump has one GOTPCREL
at +2. The constructor uses five GOTPCREL, two PLT32 and two PC32
fields. All addends are -4 except +12 for the second IV load.
Every operand destination is checked separately, including the memcpy
import and unwind PLT. One-bit changes at every stable byte fail.
Changes at each masked byte survive masking but fail destination checks.
Size-word mutations and shortened frame ranges fail too. CIE, CFA and
decoded exception records compare equal under unwind_compare_115,
including the constructor LSDA whose removal is rejected.

## Limits

A receiver is a layout model. Signedness, original trait names, live
dispatch, full nested ownership and the private crate graph remain open.
Only the selected method is credited at each descriptor. The clock
constructor uses its separate comparison. In particular the record
stand-in lacks the target drop slot at three descriptors. The variant
and text models have drop slots. All drop bodies, other paired methods, nested helper bindings, dynamic
allocator and import behavior, linked data, final relocation and
whole-ELF unwind identity remain open. Next check the drop targets
selected by the 888/8 and 336/16 descriptors.

## Reproduce

Run at repository root on Linux x86-64 with Python 3.12 and the locked
offline dependencies in build.sh (BLAKE3 1.7.0, Chrono 0.4.38 and
tikv-jemallocator 0.6.0). No compiled probe or captured binary runs.

    D=research/work-items/RE-001-node115-abci-leaf-forwarders
    (cd "$D" && sha256sum -c MANIFEST.sha256)
    W=$(mktemp -d work/leaf-methods.XXXXXX)
    bash "$D/build.sh" "$W/one"
    bash "$D/build.sh" "$W/two"
    python3 -B "$D/census.py" "$W/one" "$W/two" > "$W/log"
    diff -u "$D/offline.log" "$W/log"
    python3 -B "$D/register.py"
    python3 -B tools/byte_window_overlaps.py
    python3 -m pytest -q tests/test_fde_extents.py tests/test_register_census_delta.py tests/test_byte_window_overlaps.py
    make verify catalogue-check

Initial generation adds --write to census.py and --register to
register.py before make catalogue. No progress gate is changed.
