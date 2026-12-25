# RE-009 #3923 ABCI outer history tree advance

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at 2fd28318718303420de6dd3a8cf8fca342ea1533. Static ELF VAs only.

## Reproduce

From repository root with work/ present, Python 3.12, Capstone 5.0.7,
GNU binutils 2.42 and rustc 1.95.0. No Cargo or captured execution.

    set -eo pipefail
    q=research/work-items/RE-017-node115-digest-reference-handoff/tree-advance
    python3 -B "$q/check.py" | diff -u "$q/results.log" -

## Evidence

Change types: non-ui
Runtime logs: results.log records both bodies, commands, references,
frame bytes and negative checks. The probe appends layout.rs to
../history-iterators/layout.rs. Keep its allocator compile-only.
Proof of change: deque-frames stopped at 0x52505f0. In this 1920-byte
FDE both +0x1b and +0x68 call 0x51dbd10 with output at rsp+16.
Null first word branches to +0x71d. Otherwise the word at rsp+32
selects the 64-byte value by index. The new Rust wrapper uses a
32-byte key and two nested maps. Its PLT32 selects the outer dying_next
among three instantiations. The leaf edge base is 0x430, consistent
with eleven 96-byte entries plus 16 bytes. Types remain layout hypotheses.

## Implementation and comparison

Test results: two clean builds agreed. A further build via history-frames
checked the same text and resolved CIE and FDE. At 0x132e908 the frame
matches 70/80 raw and 80/80 with CIE distance and PC32 code/table
references resolved. All 20 exception bytes at 0x395c00 agree raw.
Only +0x393 has the +0x3a8 ud2 landing pad. The other unwrap at
+0x3a2 has no local pad. Both use 0x64df830.

One 938-byte function, 851 raw equal, 883 after resolving eight listed
four-byte PC32/GOTPCREL fields with addend -4. Zero full text matches.
All 55 residual bytes fall in the descent regions. The restricted
interpreter checks child reads and six stores for heights 0..33 from
index 3 for both versions. Five mutations to caller branches, calls
and stride fail. Frame checks change one bit per byte.

## Results and limitations

The catalogue already has node115-w20-sysroot-mono-51dbd10 using a
different candidate. No new registration or gate. Other indices,
allocator identity, dynamic panic behavior and whole ELF remain open.
Next trace the owner's own exception table and both nested releases.
