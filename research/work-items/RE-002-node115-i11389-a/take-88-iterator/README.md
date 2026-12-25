# RE-002 #11389 · How does the row destructor drain its tree on unwind?

Foundation, rust-alloc and rust-core. Linux x86-64 #115 static ELF VAs.
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 1ed5ec7eb3e6ffd85e5ec445d4c59aecfab9b7d4.

## Reproduce

From root with make fde-index, rustc 1.95.0, binutils 2.42, Python
3.12 and Capstone 5.0.7. Uses the adjacent take-88-slice probe in
two fresh directories. No target execution. See offline.log for
flags, object hashes, full hex, fields and decoded landing sites.

    d=research/work-items/RE-002-node115-i11389-a/take-88-iterator
    python3 "$d/compare.py" | diff -u "$d/offline.log" -
    (cd "$d" && sha256sum -c MANIFEST.sha256)

## Evidence

Follow the element destructor's Rust relocation to dying_next and
the corresponding call at 0x2ee7fb6 to [0x2f0a890,0x2f0ac3a).
The caller repeats while its stack count at +80 is nonzero.
Object equality rises from 906/938 to 938/938 with four sized
release slots, two navigate.rs records and two unwrap slots.
Use S+A-P without masks. Both functions reference the same compiler
symbols and the same two target addresses in order. The prior
probe uses iterator references to disambiguate record copies. Here
the slice supplies addresses for iterator placement. This is a
cross-check of shared placement, not independent address prediction.

The slice's long symbol has a truncated 256-byte section name.
Select by FUNC section index and verify its bytes. Pair code and
table PC32 entries nine bytes apart in .eh_frame. Compare entire
compiler sections including padding at indexed LSDA addresses.

| Function | LSDA | Equal | Decoded regions |
| --- | --- | --- | --- |
| 0x2f0a890 | 0x291650 | 20/20 | 3 |
| 0x2ee8820 | 0x28f930 | 52/52 | 7 |

Iterator unwrap +915 has pad +936 (ud2), while +930 has no pad.
Slice navigation +477 and first unwrap +865 have trap pads +888
and +932. Second unwrap +880 instead leads to +890. There the
exception is saved and the remaining count decremented before each
88-byte step. The row call +908 is protected by action 1 to +926
(panic_in_cleanup). Exhaustion resumes via +921. These are static
edges only. All eight omissions and 938 code and 72 table byte
mutations fail in each build.

## Controller handoff

Check node115-w4-thinlto-rust-alloc-2f0a890 against the placed
candidate and retain any existing equal record. Review the two
table ranges separately for overlap. No additional code length,
CFI, original payload type, allocator implementation or gate claimed.
Baseline make verify reported the perp_trade_limits.rs digest and
catalogue-check reported stale research/catalogue/components.json.
Next isolate the extra slice call in the 320-byte collector versus
the placed 308-byte specialization.
