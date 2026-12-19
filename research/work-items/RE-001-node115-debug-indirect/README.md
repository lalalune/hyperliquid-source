# RE-001 #3929 — Distinguishing single-load Debug forwarders

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 384836c2c7. Four S3 empty-attribution FDEs. Foundation
allocation, two rust-alloc and two rust-core. Static only. No gate.

## Evidence

All four ELF VA extents load RDI from [RDI] then jump directly.
The same unlinked eight bytes admit three Debug implementations.
The compiler's callee symbols and the target descriptor drop slots
distinguish the models. census.json retains target bytes, complete
compiler symbols, field offsets and raw differences, unwind programs,
and incoming instructions decoded from each enclosing FDE start.

| Extent, exclusive end | Incoming instruction | Descriptor | Drop | Formatter |
| --- | --- | --- | --- | --- |
| 3d194d0..3d194d8 | 43c9e01 | 6487c18 | 4357a20 | 43be0a0 |
| 41c68d0..41c68d8 | 3d39225 and 3d392f5 | direct calls | unknown | 41c9810 |
| 43508f0..43508f8 | 3d1e96b | 64786e8 | null | 43be0a0 |
| 4e01260..4e01268 | 566e411 | 64ab6a8 | 56407d0 | 4fb1330 |

Both Box descriptors have 8/8 size and alignment, a RELATIVE drop
slot, and the method at +24. Both drops load a pointer and pass 32
and zero to 0x64df4a0, resolving to 0x635de30. The third descriptor
also has layout 8/8 and lacks drop glue. The two compiled trait
objects have the corresponding distinct relocation sets. Swapping
the two receiver models fails the drop check. The three 1052-byte
callee edges lead to two existing ruint formatter windows. This
supports Box<U256> for the first and fourth, and &U256 for the third.

The second reaches a different formatter whose entire 855-byte FDE
matches Range<usize> Debug. The two callers are in 0x3d39150 and
pass stack addresses. The reference model accounts for the extra
load. Its concrete ownership is less certain without a descriptor.
Other pointer wrappers, same-width unsigned range endpoints and
private newtype names remain possible.

## Comparison and limits

Two clean builds produced nine identical local codegen objects each.
Four distinct target extents, one unlinked byte sequence stored once,
22/32 bytes equal raw and 16/16 stable. All four are relocation
qualified, none raw equal or unmatched. The only mask per forwarder
is the four-byte PLT32 at +4 with addend -4. Each bit-zero flip in
each stable byte fails comparison. Each displacement-byte flip passes
the mask and fails the destination check. Shortened unwind ranges
fail. The reference CIE and CFA programs agree. Both Box comparisons
have the four trailing DW_CFA_nop padding difference reported by
unwind_compare_115. All four lack LSDA.

The same build reproduces the three formatter bodies outside their
own compiler relocations (972/972 twice and 803/803 stable) and both
drops (12/12 twice). These supporting comparisons earn no new credit.
Formatter subcalls, data operands, transitive drop and allocator
behavior, actual dispatch, dependency versions in the original
binary, other receiver types and complete linked placement remain
open. Next check whether both range calls originate in a borrowed
field projection in 0x3d39150.

## Reproduce

From repository root on Linux x86-64, Python 3.12.3, Capstone 5.0.7,
rustc 1.95.0 59807616e with ThinLTO, 16 units and checked overflow.
build.sh uses existing locked offline ruint 1.20.0 and tikv-jemallocator
0.6.0 manifests. No-op linker, compiler objects only. No target runs.

    D=research/work-items/RE-001-node115-debug-indirect
    W=$(mktemp -d work/debug-indirect.XXXXXX)
    bash "$D/build.sh" "$W/one"
    bash "$D/build.sh" "$W/two"
    (cd "$D" && sha256sum -c MANIFEST.sha256)
    python3 -B "$D/census.py" "$W/one" "$W/two" > "$W/log"
    diff -u "$D/offline.log" "$W/log"
    python3 -B "$D/register.py"
    python3 -B tools/byte_window_overlaps.py
    python3 -m pytest -q tests/test_fde_extents.py tests/test_register_census_delta.py tests/test_byte_window_overlaps.py
    make verify catalogue-check

Initial generation adds --write to census.py and --register to
register.py before make catalogue.
