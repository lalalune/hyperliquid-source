# RE-001 · A 20-byte set layout on two cleanup paths

Foundation #3906, rust-std. Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static ELF reads only. All target addresses are original virtual addresses.

The [EVM inventory](../RE-011-i3922-evm-rpc-owned-inventory/inventory.tsv)
lists 0x29ef520 as unattributed and names two callers. This study checks
their call instructions and tests a layout hypothesis for the full 52-byte
FDE. The Rust source uses a standard library HashSet. No original element
type, container spelling or EVM behavior is claimed.

## Evidence from two paths in 0x29f0bd0

The first LSDA call-site entry covers offsets [8,13) with landing pad
+189 and action zero. On that cleanup path the call at 0x29f0cb2 receives
the pointer from object offset 0x3f0 and the second word from 0x3f8.
The other caller at 0x2962aa0 reaches the same function at 0x2967186.

On normal return the smaller caller loads the same two words and performs
the release inline. Its bytes [45,68) and [77,92) equal helper bytes
[5,28) and [30,45). The inline call and the helper's tail jump use slot
0x64df4a0, resolved by the dynamic relocation to 0x635de30.

Interpreting the second word as bucket mask m, zero skips release.
The two LEAs and AND compute (20m + 35) rounded down to a multiple
of 16. This is 20(m+1) rounded up to 16. Subtracting that offset
from the control pointer recovers the allocation base. Adding m+17
to the offset includes one control byte per bucket and 16 extra bytes.

## Compiler controls

The noinline Rust helper drops its argument. Argument promotion
exposes the two input words. The sized allocator supplies the external
sdallocx edge. Four builds use rustc 1.95.0, ThinLTO, one codegen unit,
overflow checking and opt-level 3, varying only the element type.

| Element | Function bytes | Observation |
| --- | --- | --- |
| [u8; 20] | 52 | all 48 non-field bytes agree |
| [u32; 5] | 52 | identical object body and relocation |
| [u8; 16] | 47 | different extent |
| [u8; 24] | 52 | differences at 8, 12 and 13 outside the field |

One registered target, zero raw-equal, one relocation-qualified match,
zero unmatched windows. The alternative builds receive no coverage.
48 of 52 bytes match raw. The only relocation is a four-byte GOTPCREL
field at +47. Flipping each byte individually must fail comparison
or change the verified slot. Neither caller receives coverage.

## Replay

With the pinned ELF, make fde-index, Python Capstone and Rust 1.95.0
with x86_64-unknown-linux-gnu installed, run from repository root

    p=research/work-items/RE-001-i3906-set-layout-20
    python3 "$p/verify.py" > /tmp/set-layout-20.log
    cmp /tmp/set-layout-20.log "$p/offline.log"
    python3 -m unittest discover -s tests -p test_set_layout_20_115.py
    python3 tools/byte_window_overlaps.py
    make catalogue-check

The optional --emit flag refreshes the archive, evidence, shard and index.
