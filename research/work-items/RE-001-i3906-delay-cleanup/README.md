# RE-001 #3906 · Nested delay cleanup under the alert future

Linux x86-64 node #115 at SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `e558ef9e57044b574eaedf34351c5647cdc0fb97`. One foundation window
at ELF VAs `[0x15da930,0x15daac6)`, 406 bytes.

## Evidence

The [alert thread study](../RE-001-node115-foundation-slack-alert-block-on/)
matched the enclosing 713-byte drop glue at `0x15d88a0`. Its nested
candidate compiled to 476 bytes. The calls at `0x15d8995` and
`0x15d89a3` both pass RBX+0x298 to this 406-byte function.

The new Rust model follows the state bytes relative to that argument.

* Offset 0x120 selects state 3. At 0x118, state 0 drops the boxed
  value at +0x18 and state 3 selects another state at +0x112.
* Inner state 0 drops the box at +0xe0. State 3 drops the box at +0xb0,
  then the delay at +0x40 and finally clears +0x111. The delay contains
  a tagged scheduler handle and a timer starting at record offset 0x50.
* The guard order also determines the unwind paths. An exception in
  the active box's virtual destructor lands at +333 and releases the box
  and delay. An exception in the last-owner release lands at +313 and
  releases the timer. The replay compares all eight LSDA rows, CIE,
  CFA, personality, action filters and type entries.

The slot types and opaque spaces model layout and ownership. The model
does not determine the original source names, erased payload types, or
how a future enters each state. The sized allocator follows the
[collector probe](../RE-001-i3906-btree-key-collector/probe.rs).
The scheduler crate keeps two distinct Arc slow paths external. The
timer implementation is represented by a non-inlined drop boundary.
No scheduler internals, timer body or application behavior are claimed.

## Independent controls and placement

The compiler emits two additional functions that refine the bindings.
Neither adds a registry interval.

| ELF VA | Symbol in the model | Raw | Outside RELA | Placed |
| --- | --- | --- | --- | --- |
| 0x15da930 | drop_in_place of Record | 364/406 | 354/354 | 406/406 |
| 0x15ddc80 | drop_in_place of Cleanup | 76/96 | 72/72 | 96/96 |
| 0x15e7650 | Box deallocation | 39/43 | 39/39 | 43/43 |

The 96-byte control also matches the [registered Sleep cleanup](../RE-002-node115-tokio-delay-drops-link/)
at file offset 768 of its linked-code.bin. Its two Arc symbols at +27
and +44 select GOT slots 0x64dfdc8 and 0x64dfdb8 respectively. Reusing
these symbols fixes the calls at +265 and +282 in the new body. Both
timer edges point to 0x15df190, independently checked against offset
2354 of the [runtime study](../RE-002-node115-tokio-runtime-drops-link/)'s
linked-code.bin. The 43-byte Box control checks the allocator tail.
The ELF GOT and dynamic PLT entry establish the remaining destinations.

All 13 fields in the record are four-byte PLT32 or GOTPCREL displacements
with addend -4. The replay checks their instruction forms and initial
zeroes, then writes symbol or slot VA minus four minus field VA into the
compiler output. No other bytes change. A separately compiled control
using outer state 2 disagrees at fixed offset 15. Swapping the Arc
symbols preserves all fixed bytes and fails full placement.

## Reproduction

From the repository root, use Python 3 and rustc 1.95.0 with the
x86_64-unknown-linux-gnu standard library installed.

```sh
d=research/work-items/RE-001-i3906-delay-cleanup
python3 -B "$d/replay.py" | diff -u "$d/offline.log" -
python3 -B -m unittest discover -s tests -p test_delay_cleanup_115.py
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

The script compiles twice in separate temporary directories, compares
the extracted symbols, fields and unwind records, then builds the
negative control. Use `--write` to regenerate records.json and placed.bin.
The unit tests work from the archived compiler data alone. No node
code or compiled probe is executed.
