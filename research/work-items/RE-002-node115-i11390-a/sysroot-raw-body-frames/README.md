# RE-002 #11390 · Ordinary unwind frames for exact sysroot bodies

Foundation, Linux x86-64 node #115 ELF VAs, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base f00aaa6bfb03b4c52d03ea4b3193ee0ce6fe956c.
The adjacent unwind work required an LSDA. Here the question is whether
ordinary frames for unrelocated published code reproduce independently.

## Evidence

Change types: non-ui

Test results: Two identical static runs with Python 3.12.3, pyelftools
0.33, GNU ar 2.42 and the published Rust 1.95.0 Linux x86-64 sysroot
(MIT OR Apache-2.0). Run from the repository root.

```sh
p=research/work-items/RE-002-node115-i11390-a/sysroot-raw-body-frames
python3 -B "$p/compare.py" | cmp - "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Runtime logs: offline.log pins compiler, archive and object hashes. MATCH
columns give crate, source FDE offset, target PC range (exclusive end),
full code hash, first and last eight bytes, target FDE and CIE, source
and target record hex, raw equal bytes and object section. SKIP records
give code hash, source multiplicity and all target candidates.

Proof of change: Of 1,553 zero-augmentation source FDEs, 1,417 have
code relocations. Of the other 136, 90 lack a target and 25 have
ambiguous pairings. Five core and sixteen std bodies (zero alloc)
match all 5,295 code bytes. Their previously untested frame records
match 670/812 bytes raw and 812/812 after link placement. The shared
24-byte CIE at 0xca6ed8 matches raw. For example CStr::from_bytes_with_nul
at [0x167e030,0x167e141) binds FDE 0xcc2c2c, whose text field
fc b3 9b 00 points from 0xcc2c34 to 0x167e030.

## Implementation and comparison

Use actual FDE ranges inside .text. Require the source PC32 reference
at +8 with zero addend to span the whole code section. Select by digest
in both directions within this cohort, then check all code bytes. Only
after selection compare the complete frame, calculating the backward
CIE distance at +4 and signed PC-relative displacement at +8. No masks.
Changing either end of the code or one byte each of the length, CIE,
PC, range, augmentation length or first frame instruction fails equality.
Two CIE changes per binding also fail.

## Results and limitations

All 21 code hashes already match catalogue windows. Controller candidates
are only the MATCH FDE ranges (length of target hex) and one shared CIE
in .eh_frame subject to deduplication. No gate, new text, runtime,
whole ELF or unique source ownership claim. No compiler rebuild.
Next resolve code relocations independently for ordinary frames.
