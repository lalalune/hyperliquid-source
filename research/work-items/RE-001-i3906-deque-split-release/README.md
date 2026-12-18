# RE-001 · Deque backing releases across split slices

Foundation #3906, rust-alloc. Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference revision c63211e846df7c5288b582334670be70f27ee0ce.
All addresses are ELF virtual addresses.

The [row clone records](../RE-010-i3919-exchange-l1map-row-clones/records.json)
point to 0x57db290. Does its backing allocation scale agree with both
slice loops? Compare a second release that uses a different scale.

## Evidence

| New outer FDE | Existing loop | Capacity scale | Loop call sites |
|---|---|---|---|
| 0x57db290, 36 bytes | [0x585aa20](../RE-002-node115-sysroot-peer-relocations/README.md) | 112 | 4 |
| 0x57da350, 40 bytes | [0x585ed10](../RE-001-node115-p06-l1map-readers/README.md) | 40 | 2 |

Both wrappers call the loop at +4 then skip deallocation for zero
capacity. At +21 the first uses 48 6b f0 70 and the second shifts
by three then multiplies by five with LEA. Both increments in each
target loop match its outer scale. The two loop references and the
outer tail in each case resolve to slot 0x64df4a0, whose RELATIVE entry
gives 0x635de30, consistent with the compiler's _rjem_sdallocx.

The [records](records.json) preserve 64/76 raw and 60/60 non-field
matches. Only PLT32 at +5 and GOTPCREL at +30 or +34 are masked,
width four and addend -4. Each single-byte mutation fails comparison
or destination checks. Previously registered child evidence is replayed
using the placed first body and the second object's fields at +109
and +267. Neither child earns additional coverage.

The [local model](probe.rs) drops two slices and models storage release
through ManuallyDrop. Its own first loop differs at the [raw offsets](offline.log)
starting at +64. Its second loop is 249 versus 273 bytes. The wrappers
alone cannot identify the element types. Next isolate how arranging the
two slice drops changes the guard and register allocation. The probe
assumes matching deque layouts and non-unwinding destruction, consumes
the input and is only for static comparison.

## Reproduction

Use the pinned node and FDE index, Capstone 5.0.7 and Rust 1.95.0 for
x86_64-unknown-linux-gnu. From repository root run

    python3 research/work-items/RE-001-i3906-deque-split-release/verify.py
    PYTHONPATH=tests python3 -m unittest test_deque_split_release_115
    python3 tools/byte_window_overlaps.py
    make catalogue-check

The verifier rebuilds the manifest-pinned source with O3, ThinLTO,
one codegen unit and overflow checks. No captured code is executed.
