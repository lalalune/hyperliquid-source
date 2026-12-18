# RE-001 #3906 | What does the repeated slot in the three-Arc group release?

Foundation, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference main cc6aca87d3, static reads and offline Rust compilation.
One rust-alloc layout comparison. No first-party or gate claim.

## Reproduce

Run from the repository root on Linux x86-64 with Rust 1.95.0, Capstone
5.0.7, pyelftools 0.33 and the locked offline dependency prerequisites.

```sh
d=research/work-items/RE-001-node115-foundation-notify-owner
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 "$d/check.py" >work/notify-owner.log
cmp "$d/offline.log" work/notify-owner.log
objdump -d -Mintel --start-address=0x5a8e8a0 --stop-address=0x5a8ea8a artifacts/node/115/hl-node
make verify catalogue-check
```

For the original registration use `python3 "$d/check.py" --register`
and `make catalogue`. [build.sh](build.sh) gives the two independent
compilations of main.rs and the control. They share locked Cargo builds
of node115-base and the RE-008 sender graph for the allocator. The
probe uses ThinLTO, 16 codegen units and a cold callsite threshold of 75.
No linked image runs. The original graph and options remain unknown.

## Evidence

The three-Arc group at +0x88 of the [out_recver capture](../RE-001-node115-foundation-out-capture/)
drops via 0x5a56f00. Instructions at 0x5a56f27, 0x5a56f45, 0x5a56f69 and
0x5a56f80 all reach slot 0x64e6f10. Its RELATIVE addend gives the start
of the .text range [0x5a8e8a0, 0x5a8ea8a) covered by FDE 0x13ab744.
All coordinates are ELF VAs. See [offline.log](offline.log) for raw
instructions, the compiled symbol, binding checks, CFI and LSDA 0x3eb444.

The finalizer operates on an allocation of 0x218 bytes. Four table
deallocations use pointer/mask pairs at +0x140, +0x188, +0x1b8, +0x1e8.
Their data strides from the allocation formulas are 40, 32, 20 and 32.
After the second table the code frees the buffer at +0x28 and checks
the high-bit-only sentinel at +0x40. On the present path it can release
another buffer, test +0x78 for null and call through two loads at
0x5a8e96e. The third table precedes a second sentinel test at +0x90
and the 0x5a4d200 call. The fourth precedes the weak decrement.
The cleanup edges reach 0x4ecfb90 and 0x4ecfb50. The verifier checks
both full helper bodies outside their respective allocator displacements
and checks each binding. Both already have registrations and earn no
additional credit.

## Comparison and limits

The [Rust witness](main.rs) uses four standard HashMaps, a String, an
optional 80-byte record containing another String and callback, and an
optional owned DailyLiner. The field offsets and release order agree.
Neither the key/value split nor the callback ABI, lifetime, destination
or vtable identity follows uniquely. The writer wrapper models an
out-of-line release with a five-byte jump to a 450-byte drop. The target
callee measures 360 bytes. Allocator lengths also differ (152 vs 165).

Both compiled Arc finalizers and their relocations repeat. The CFI and
LSDA bytes match. [body.bin](body.bin) and [windows.json](windows.json)
retain the unmodified 490 bytes and each field. 448 bytes match raw,
434/434 outside 14 four-byte PLT32/GOTPCREL operands, with direct and
GOT destinations checked by the sibling lock-finalizers comparator.
One relocation-qualified, zero raw-identical and zero unmatched among
the selected windows. All 490 low-bit flips and short and long inputs
fail. A plain optional DailyLiner produces 475 bytes. Remaining work
includes the callback origin, writer, allocator, personality, data and
whole-image layout. Next trace the store to +0x78 in a constructor.
