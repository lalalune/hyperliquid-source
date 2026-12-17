# RE-011 #3918 · evm slot hashing inside zero-old rollback

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 15e41bdf5f25b4f91549fc181a6dc8ccc414bdfe. The zero-caller replay
previously stopped at the 198 vs 188 byte mismatch for hash_slot.
This packet follows the actual object edge into that helper.

## Reproduce

From repo root with work/ present, cached locked packages, Python 3.12.3,
Capstone 5.0.7, GNU binutils 2.42 and Rust/Cargo 1.95.0, run

```sh
d=research/work-items/RE-011-node115-transient-rollback-branches
python3 "$d/address-prefix-i3918/replay.py" >work/address-prefix.log
python3 "$d/slot-prefix-i3918/replay.py" >work/slot-prefix.log
sha256sum -c "$d/slot-prefix-i3918/MANIFEST.sha256"
```

offline.log includes the zero-caller replay, FDE records, disassembly,
raw bytes, expression fingerprints and test outcomes. Temporary paths
and trailing spaces in the log are normalized. No captured execution.

## Evidence and comparison

VA less 0x1000 gives the code file offset. In the 189-byte handler at
0x5be3340, address success initializes the buffer to zero (0x5be3366,
0x5be3369) and the length byte to zero (0x5be337e). The PLT32 field
at +0x4a in each independent release PIE object identifies the local
writer. Placing the four caller relocations as in zero-caller gives
189/189 bytes including the call at 0x5be3389. It selects exactly
[0x5be2d40,0x5be2dfc). The caller checks the returned bit count at
0x5be338e, folds the remaining pair at 0x5be33ab and passes RDX to
0x5be1140 at 0x5be33ca.

For four little-endian lanes a,b,c,d the zero-count path consumes
a,b and leaves c,d at 128 bits. The caller's empty-buffer finish
branch cannot be taken after this writer. Above 64 bits the writer
first consumes the old buffer then follows the same pair path.
For 1..64 it appends a, consumes that block, consumes b,c and
retains d with high half zero at 64 bits. The shared comparison
uses four u64 loads instead of the address writer's 8+8+4 layout.
All 63 instructions on each side are visited across the 129 cases.
Two clean locked offline --emit=obj -Crelocation-model=pie builds
agree with all four symbolic target stores for every case. No masks
or writer relocations. The count threshold mutation changes 64 alone.
Length changes affect 64 and 65 cases. Substituting c for d at
+0x6a changes 64 cases. Temporary Rust tests vary each key bit at
17 prefix lengths and compare packed blocks through 17 suffix writes.

## Limits

Assumes disjoint valid storage, normal return and the specific
instructions pinned here. Scratch state, timing, faults and other
callers are outside scope. The helper remains 198 vs 188 bytes.
The existing rust-core comparison already covers this FDE. No new
registration or gate. Next trace the nonzero-old insertion caller's
growth path and check whether it shares this writer.
