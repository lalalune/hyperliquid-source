# RE-001 #3906 — What feeds the key collector at 0x44dceb5?

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base and reference tree `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
Independent MIT Rust layout probe in row.rs. Only this subdirectory changes.

## Evidence

The parent packet checked the argument pointer at this call.
RE-007-i3912-l1map-book-collect compared the consuming fold and explicitly
left its callback unmeasured. This adds the complete callback FDE at ELF
VA [0x44dcd90, 0x44dcf71). records.json retains the readelf bounds, original
bytes and complete instruction stream. At 0x371320f the fold calls this
entry and tests the returned byte against 2. The callback reads a word
and byte through the input reference, preserves them at output offsets
0 and 8, and fills the last 24 bytes at +16.

| Direct call VA | Destination | Observed interface and Rust interpretation |
| --- | --- | --- |
| 0x44dce06 | 0x3c6dc40 | Nonzero owner byte +224 selects a slice at +8 and a borrowed filter with key field pointers and two captured words. |
| 0x44dceb5 | 0x3dbd970 | Zero selects the tree at owner +176. The nine-word Keys projection duplicates both ends and uses length zero for a null root. |
| 0x44dcef1 | 0x457c740 | Passes the resulting vector, owner, key pointers and two words in a 64-byte task. |
| 0x44dcf38 | 0x451f270 | Passes an owning iterator after converting the scan result. The minimum signed word selects tree form, otherwise the ring gets tag 2. |

The two paths join at 0x44dcf3d. Layout witnesses include a bool for
the key byte, a 56-byte row and BTreeMap for the returned value.
These are inferences. The entry stride, nominal types and meanings of
the capture words are unresolved. The scoped filter copies the two
context words together before the borrow. Direct field initialization
in an exploratory build scheduled the vector load earlier.

## Reproduce

From the repository root with work/ present, run

    python3 research/work-items/RE-001-i3906-btree-key-collector/row-project-44dcd90/replay.py
    (cd research/work-items/RE-001-i3906-btree-key-collector/row-project-44dcd90 && sha256sum -c MANIFEST.sha256)

offline.log records tool versions and checks. The replay uses the
repository's MIT object reader and comparator. records.json gives the
exact rustc command run in each fresh scratch directory. This is a
standalone std probe with no Cargo dependencies or linked executable.
Only static ELF reads and local compilation occur. No node code runs.

## Implementation and comparison

One previously unmeasured function, one relocation-qualified match,
zero raw-equal functions and zero unmatched. Two builds agree on all
481 source bytes and four relocations. body.bin is the unplaced symbol.
467/481 bytes agree directly. Only R_X86_64_PLT32 fields at +0x77,
+0x126, +0x162 and +0x1a9 are masked for qualification. Applying S+A-P
with A = -4 and the recorded target assignments gives 481/481 without
masks. The destinations are target observations, not independent proof
of helper identity. Moving the mode to +232 breaks byte 46. Flipping
one low bit at each position breaks the placed comparison, including
all 16 bytes skipped by qualification.

## Results and limitations

Controller proposal in proposal.json covers only this FDE. No shared
registry edits or gate request. The Rust scan, collect and reduce
boundaries are external stand-ins. No callee, allocator, data, vtable,
unwind equivalence or whole-ELF credit is requested. Next check whether
0x457c740 consumes all eight words of the selected-key task and how it
releases the vector on unwind.
