# RE-002 #11389 · Can both Take guards reach the full Row slice in one build?

Foundation, rust-alloc and rust-core. Linux x86-64 node #115 ELF VAs.
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 89df23d4ac8895ac5c4833c5959f2e13c7e24b18.

## Reproduce

From repository root with make fde-index, Python 3.12, Capstone 5.0.7,
binutils 2.42 and rustc 1.95.0. Static only. Two fresh builds of the
adjacent take-88-rank probe, optimized with overflow checks and four CGUs.
See offline.log for source and object hashes, exact flags and hex.

    d=research/work-items/RE-002-node115-i11389-a/take-88-guard-slice
    python3 -B "$d/joint.py" | diff -u "$d/offline.log" -
    (cd "$d" && sha256sum -c MANIFEST.sha256)

## Evidence

The earlier take-88-collector build had a 324-byte slice. Here select
references from_iter_in_place, whose normal suffix drop and source
guard reference the same 934-byte slice symbol in unit 2. The first
attempt to require the destination guard to use that symbol failed.
It uses a unit 0 copy with a different relocation at +909. Following
both symbols independently reaches two 155-byte row destructors with
identical code and relocations. Both slice copies converge after
placement. This accounts for both guards' children in one Rust build.

| FDE start | Role | Raw equal | Placed equal |
| --- | --- | ---: | ---: |
| 0x2ee7920 | destination | 72 | 86 |
| 0x2ee76e0 | source | 101 | 115 |
| 0x2ee8820 | slice | 890 | 934 |
| 0x2ecf610 | navigation | 342 | 350 |
| 0x2ee7f30 | row | 148 | 155 |
| 0x2f0a890 | dying iterator | 906 | 938 |

## Implementation and comparison

Six distinct complete FDE bodies, 2459/2578 raw, 2578/2578 placed.
Use S+A-P without masks, earlier helper VAs, RELATIVE slots, resume
PLT and the two iterator-referenced navigate.rs locations as in
take-88-slice. Redirecting either guard to the single-row drop fails.
Every omitted relocation and single-byte bit flip fails.

## Results and limitations

The 308-byte collector at 0x2eea5d0 calls the slice at +240 and
guards at +281 and +289. The 316-byte candidate emits an extra
tail jump at +276 to the slice after setting pointer 8 and length
zero. Target returns at +272. Disassembly offsets are relative,
unplaced displacements are placeholders. Exclude this unequal extent.
Keep the earlier collector comparison. Controller can attach this
as call evidence to existing windows, with zero new interval credit.
No original type, linker folding, complete allocator, binary or gate
claim. Next trace the additional Vec cleanup calling this slice.
