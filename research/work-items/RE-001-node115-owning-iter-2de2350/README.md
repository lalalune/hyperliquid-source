# RE-001 #3906 · Owning iterator cleanup for 88-byte and 56-byte rows

Foundation allocation, rust-core dependency. Linux x86-64 node #115
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference ea9be65410. Can one build explain the tag-2 cleanup at 0x2de2350
and distinguish similar drops by their actual tree and slice callees?

## Evidence

ELF virtual addresses with exclusive ends. Each row is one complete
.eh_frame FDE. Calls are decoded from the enclosing caller FDE start.
The last row is excluded.

| Extent | Direct calls | Stride | Tree | Slice | Raw equal |
|---|---|---:|---|---|---:|
| 0x29e94b0..0x29e958a | 0x29a9c93, 0x29a9d4c | 56 | 0x24812e0 | 0x24af750 | 186 |
| 0x2de2350..0x2de242a | 0x2cf9c0d | 88 | 0x2483990 | 0x24abca0 | 186 |
| 0x3cf6660..0x3cf673a | 0x3bcad32 | 88 | 0x3938810 | 0x452d3a0 | 189 |
| 0x4355680..0x435575a | 0x4344c9e | 56 | 0x39403e0 | 0x4530ce0 | 189 |
| 0x3cf7320..0x3cf73fa | 0x3bf92e0 | 56 | 0x393bf20 | 0x452d8d0 | 189 |

At +8 the first dword is compared with 2. Other values tail jump at
+72 to the tree helper. The tag-2 arm reads capacity, buffer, head
and length at +8, +16, +24 and +32. It handles zero length separately
and splits a wrapped range at capacity. Calls at +106 and +117 drop
the two slices. If the first unwinds, the landing pad at +170 calls
the slice helper at +179 for the remaining part. Zero capacity skips
the release. The allocation size scales by 88 or 56. The release
and double-panic slots resolve to 0x635de30 and 0x1680cab.

## Interpretation and comparison

[it81.rs](it81.rs) uses the MIT layout carriers from
[dispatch rows](../RE-001-node115-dispatch-rows/probe.rs) and the
repository L1Map. The enum models the hybrid map's owning iterator
as in [RE-010](../RE-010-i3912-l1map-iterator-drops/README.md).
The 88-byte pair contains a 40-byte callback key and a 48-byte tagged
value. The 56-byte pair uses a 24-byte key and a map of the first pair.
Names, payloads and callback semantics remain inferred.

Two unlinked STT_FUNC bodies in bodies.bin qualify at four placements,
750/872 bytes raw and 744/744 stable. Each masks five four-byte PLT32
and three four-byte GOTPCREL fields with addend -4. The checker also
requires every linked destination. comparison.json records raw target
bytes, symbols, hashes, field offsets, callees and frames. The tree
and slice symbols actually referenced by the two compiled functions
qualify independently at all eight destinations. CIE with normalized
personality, CFA and LSDA agree for all twelve FDEs. The four roots
have 132 LSDA bytes. Already registered helpers receive no new credit.

At 0x3cf7320 the same 56-byte model passes the parent comparison and
unwind check but fails both helper extents (430 vs 985 and 388 vs 308).
Try the 20-byte key and nested result layouts suggested by the sysroot
registrations at 0x393bf20 and 0x452d8d0. Deeper helper targets,
callback tables, linked placement, complete caller coverage, component
denominator and whole-ELF identity remain open. No gate change.

## Reproduce

At the repository root with rustc 1.95.0 (59807616e, LLVM 22.1.2),
Python 3.12.3 and Capstone 5.0.7, use fresh directories. build.sh uses
the locked vote-map allocator dependency offline, ThinLTO, 16 codegen
units, overflow checks, v0 names, opt-level 3 and linker=true. No probe
or captured executable is run. The comparison rejects short bodies,
short FDEs and a low-bit flip at every byte position of each parent.

```sh
p=research/work-items/RE-001-node115-owning-iter-2de2350
for i in a b; do bash "$p/build.sh" "work/clean81$i"; done
python3 -B "$p/check.py" work/clean81a work/clean81b | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

Append `--write` to check.py to regenerate the binary and report.
This build supplies the baseline for the capacity reload experiment
at 0x4ded240 and 0x562dd40. All four accepted placements already exist
in the owned-map-row88 and L1Map owned iterator shards. Use
`--check-prior` to verify both hashes and extents. No new registration.
