# RE-009 #3910 · Summary vector growth at 0x43bd320

Storage, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Based on the [Rayon checkpoint probe](../RE-009-i3910-checkpoint-rayon/README.md)
at f6b9b5342d. Can its workers' shared growth call and the next allocation
step be reproduced together?

## Evidence

ELF VAs. The worker calls at 0x3ebea13 (Es), 0x3ebe6fa (Ea) and
0x3ec1667 (Ec) share GOT slot 0x64e8c78. Its RELATIVE addend
0x43bd320 starts a 99-byte FDE ending at 0x43bd383. The old capacity
at +0 selects twice itself or one when zero. At 0x43bd345 and 0x43bd34b
the alignment and stride passed to 0x43bd550 are eight and 2064.
On success 0x43bd364 writes the pointer to +8, then 0x43bd368 writes
the new capacity to +0. The failure path forwards two words through
0x64df498 to 0x141e264.

[probe.rs](probe.rs) uses the summary type and append from record.rs.
The comparison follows the compiler relocation from append at +0x3b
to grow_one, then +0x35 to finish_grow. Two alternative layouts
(u16 and an over-aligned buffer) keep the shared helper generic. Their
growth functions are both 100 bytes. A u8 trial gave a 222-byte
finish_grow. The Rayon compilation itself emitted a 38-byte grow_one
calling grow_amortized. One ThinLTO codegen unit and the two layout
controls reproduce both target extents together.

[census.json](census.json) preserves the unplaced compiler output,
relocations, FDE and CIE pairs, negative controls and the worker operands.
[bodies.bin](bodies.bin) contains the new 99-byte body. It gives
93/99 raw and 91/91 outside the compiler's PLT32 at +0x35 and
GOTPCREL at +0x5f. Evaluating destination minus field VA minus four
reproduces all bytes. The 233-byte 0x43bd550..0x43bd639 gives
217/233 raw and 217/217 outside four GOTPCREL fields. The linked
slots for rallocx, realloc, mallocx and malloc are checked separately.
Both CIEs and CFI programs agree and neither uses an LSDA. Every
single-byte flip, shifted destination, shifted entry and truncation
is rejected. Only grow_one adds a rust-alloc dependency window.
The shared helper already has a window and earlier
[layout evidence](../RE-009-node115-retention-row-count/scan-growth/README.md).

## Reproduce

Linux x86-64, rustc 1.95.0 (59807616e, LLVM 22.1.2), Python 3.12.3,
pyelftools 0.33 and Capstone 5.0.7. The build selects only
tikv-jemallocator 0.6.0 and its dependencies from the locked
RE-009-node115-db-table-delete manifest and saves ThinLTO objects.

```sh
set -eu
p=research/work-items/RE-009-i3910-checkpoint-grow
for i in a b; do
    bash "$p/build.sh" work/gg23$i
    python3 -B "$p/census.py" work/gg23$i >work/growth23$i.log
    cmp "$p/offline.log" work/growth23$i.log
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Initial recording used --write. Register with
`python3 -B "$p/census.py" work/gg23a --register` and `make catalogue`.
[offline.log](offline.log) records the comparison. Both independent
programs checked capacities through 33 pushes and preserved the backing
pointer, capacity and contents at signed layout and multiplication
overflow. These are safe try_reserve_exact controls. They do not force
a failed allocation in the native worker. Only independently compiled
code ran.

## Limits

Helper placement uses observed destinations. Allocator implementations,
the actual failure path beyond handle_error, allocation policy, final link
and whole storage identity remain open. The next question is how the
0x43d7470 row consumer passes a summary to this vector.
