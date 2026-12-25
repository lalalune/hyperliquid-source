# RE-001 #3906 — Where does the selected-key producer return its list?

Foundation utilities, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base and reference 8ba3a53f95add1debf928adfe95a95d6be4b55ad.
Only this MIT packet changes. The question is the result slot and
instruction ordering in the collector reached at 0x44dcef1.

## Evidence

The target FDE covers ELF VAs [0x457c740,0x457c918). See records.json
for full bodies, displacement fields, stack sequence and exception data.
The sibling batch-unwind records provide the caller and producer frames.
At +0x4b R14 gets RSP+0x90. At +0x53 RDX gets the five-word capture
block at +0x58. RCX gets length from +0x50. Three words copied to RSP
become the by-value vector argument via RSI. RDI receives R14 before
the call at 0x457c7b3. Afterward the 24 bytes at R14 are moved to the
same stack slot that previously held the input vector. The loop reads
head, tail and length there. The iterator later occupies +0x40.

This agrees with the two result shapes in the vendored Rayon 1.10.0
iter/extend.rs fast_collect and BTreeSet ParallelExtend. The Rust
model represents a single vector or a linked list of vectors. Only the
list branch is constructed for this filter. This is a layout inference.
The independent model leaves the producer external and uses the sibling
ranked-insertion comparison's allocator, score order and compiler profile.

## Reproduce

From repository root with work/ present, Python 3.12.3, Capstone 5.0.7,
GNU readelf 2.42, rustc 1.95.0 (59807616e) and no Cargo dependencies run

    d=research/work-items/RE-001-i3906-btree-key-collector/producer-result
    python3 "$d/replay.py" | diff -u "$d/offline.log" -
    (cd "$d" && sha256sum -c MANIFEST.sha256)

Use --emit to regenerate records and body.bin, the unplaced Rust symbol
for controller comparison. Two clean builds agree. Exact flags and source
digest are in records.json. Only locally compiled Rust tests execute.
The synthetic producer checks length, capture order and transfer through
empty and nonempty batches, repeated keys and multiple tree levels.
It supplies no evidence about actual filtering or parallel execution.

## Implementation and comparison

The sibling model gives 488 bytes with a direct list return. The enum
and separate gather give 472 and the target 0xa8 stack frame. The
same object build still produces the matched fold and insertion bytes.
One complete collector, zero raw matches, zero relocation-qualified,
one unmatched. Raw 416/472. Applying S-4-P to seven recorded four-byte
PLT32 and GOTPCREL operands gives 441/472. All offsets outside
[0x4b,0x6d) then agree. In particular the three direct calls to produce,
fill and drop the remaining list have the target instruction offsets.
Placement uses the observed destinations. It does not prove the external
producer or destructors.

The compiler schedules the R14 LEA at +0x65. The diagnostic checks
the seven decoded instruction encodings, including the six in original
relative order, and verifies that they leave RSP unchanged and do not
access R14. It rejects a low-bit change at every position. This diagnostic
does not change, reorder or mask any comparison bytes. The exception
table also differs. Cleanup action 1 starts at +0x1b8 for 18 bytes
in Rust versus +0x1c0 for 10 in the target, with the same +0x1d2 pad.

## Results and limitations

Controller candidate in proposal.json for an aligned unmatched window.
No additional credit for the overlapping cleanup suffix. No gate request.
Helper identity, full exception metadata, data and whole ELF remain open.
Next test the inlining boundary between parallel extension and the
producer against both the LEA position and the exception region.
