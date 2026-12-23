# RE-010 #3917 | Withdrawal append cleanup at 0x3566190

Bridge, Linux x86-64 node #115. SHA-256 of `artifacts/node/115/hl-node`
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference revision `6e25ab5db54d9fc8de9567d5e270980df2a34bc6`.
Static-only comparison. Can one typed withdrawal build reproduce the
cleanup of the pending row and remaining vector, including the distinct
destructors each path calls?

## Evidence

The [withdrawal promotion](../RE-010-i3917-bridge-linked-decisions/ring.json)
at 0x38930b0 calls the 3,475-byte FDE [0x3566190, 0x3566f23).
The displacement is at +240. Addresses are ELF VAs. Offsets below
are decimal, measured to the first displacement byte from the start of
the named FDE. [records.json](records.json) preserves the branch bytes
and the observed destinations. The append calls 0x3911120 at +919,
0x3909ff0 at +1063 and 0x3d65ee0 at +2211. Cleanup calls at +3397,
+3421, +3442 and +3455 reach 0x36e1920, 0x34a4480 twice and 0x34aaf30.
0x36e1920 calls 0x3909ff0 at +119. This last parent is an edge check only.

At 0x34aaf30 the code adds 96 to RDI before calling 0x3d65ee0.
It compares the word at +32 with 0x8000000000000000. An unsigned
value at or below that threshold takes the tail jump to 0x34a4480
after adjusting the pointer by 32. The landing pad uses the same
test and a call to the same destination. The vector iterator calls
a different 330-byte copy, 0x3d54e40, on both paths. The two copies
share the two tree walks but use different 139-byte cleanup functions.
The two tree walks reach the same panic Locations in
`alloc/src/collections/btree/navigate.rs` at 600:48 and 198:39.

| FDE start | Typed interpretation | Length | Raw equal | Equal outside RELA | Fields | Direct targets within the comparison |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| 0x34aaf30 | DedupSortedIter drop | 91 | 72 | 71 | 5 | +23 → 0x3d65ee0, +52 jump and +73 call → 0x34a4480 |
| 0x3d65ee0 | Vec IntoIter drop | 192 | 168 | 168 | 6 | +62 and +141 → 0x3d54e40 |
| 0x34a4480 | pending Votes drop | 330 | 310 | 306 | 6 | +151 → 0x3911120, +279 → 0x3909ff0, +312 → 0x34aedf0 |
| 0x3d54e40 | remaining Votes drop | 330 | 308 | 306 | 6 | +151 → 0x3911120, +279 → 0x3909ff0, +312 → 0x3d5beb0 |
| 0x34aedf0 | second L1Map drop | 139 | 136 | 135 | 1 | +119 → 0x3909ff0 |
| 0x3d5beb0 | second L1Map drop | 139 | 135 | 135 | 1 | +119 → 0x3909ff0 |
| 0x3911120 | digest dying_next | 938 | 906 | 906 | 8 | none |
| 0x3909ff0 | empty voter dying_next | 834 | 803 | 802 | 8 | none |

## Implementation and comparison

[entries.rs](entries.rs) replaces just the main function of the
[typed row probe](../RE-010-i3917-bridge-withdrawal-collect/probe.rs)
and adds two consuming tree iterator instantiations. The record and
promotion roots retain the 96-byte payload and Votes row, including
a map keyed by a 32-byte digest and a second map with an uninhabited
key. These types and the inlining context are hypotheses. The four
codegen units are an experimental setting. The object indices in
the records enumerate all sorted object filenames, including the
allocator shim. The comparison follows actual source relocations,
including local section references and LLVM clone suffixes, before
shortening names for the report. The append object's final iterator
cleanup at +2535 selects the root.

[bodies.bin](bodies.bin) holds unmodified object text. Each range
must equal a complete target FDE outside disjoint four-byte zero
fields with addend -4. R_X86_64_PLT32 checks direct branches or
_Unwind_Resume. R_X86_64_GOTPCREL checks slots and destinations for
sdallocx, panic_in_cleanup and unwrap_failed. R_X86_64_PC32 checks
the two panic Locations, path suffixes and coordinates. The checker
compares CIEs and CFI, allowing trailing zero CFI padding on frames
with exception tables. It checks the personality indirection and
the six emitted LSDAs byte for byte. The two plain frames have
no LSDA and compare without padding normalization.

Eight physical FDEs have 2,838/2,993 raw bytes equal and all
2,829 bytes outside 41 fields equal. Six distinct object layouts
remain after grouping the two pairs by object bytes and field offsets.
All eight already have dependency windows. No additive registration,
component credit or gate change. The new evidence is the joint
instantiation and branch selection across both cleanup paths.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3, GNU
binutils and rustc 1.95.0 (59807616e, LLVM 22.1.2), run

```sh
p=research/work-items/RE-010-i3917-bridge-append-cleanup
python3 -B "$p/append.py" > work/append-replay.log
cmp "$p/offline.log" work/append-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x3566190 --stop-address=0x3566f23 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x34aaf30 --stop-address=0x34aaf8b artifacts/node/115/hl-node
```

The checker runs rustc directly with the flags in [offline.log](offline.log),
without Cargo or third-party Rust crates. Two fresh four-unit builds
must agree. The three-unit control changes only the unit count. It
still reproduces the pending Votes cleanup, but following +23 then
+62 now reaches a same-size copy with 211 differing bytes outside
RELA. The raw control bytes and differing offsets are in records.json.
The checker also rejects truncation, first-byte corruption, removal
of the last relocation, LSDA corruption, shifted root destinations
and swaps of either pair at its callers.

## Remaining gaps

The four-unit append body is 2,555 bytes against 3,475. The earlier
linked probe emitted 4,881. Neither is an aligned comparison.
The new body calls DedupSortedIter::next at +539. The target instead
contains two tree walk calls before the vector cleanup. Next isolate
the inlining of the deduplication loop while retaining those two calls.
No equivalence is claimed for that parent, external allocator or
panic bodies, global symbol placement, vtables, other data or the
complete bridge. No captured code was executed.
