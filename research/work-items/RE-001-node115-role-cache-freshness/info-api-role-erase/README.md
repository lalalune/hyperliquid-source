# RE-012 #3921 Info API role context removal across two tables

Linux x86-64 node #115 only, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Component info-api. Base cff512503388b0cb674f879ab337de178928e75a.

## Reproduce

From repository root, Python 3.12, Capstone 5, binutils 2.42,
rustc 1.95.0. No external Rust crates. Only independent fixtures run.

```sh
d=research/work-items/RE-001-node115-role-cache-freshness/info-api-role-erase
bash "$d/check.sh" | cmp - "$d/offline.log"
```

## Evidence

The site packet identified the key. This packet follows the role
wrapper unwind at 0x2505b09 through 0x64e1088. offline.log includes
both FDE bounds, the complete destructor disassembly and bytes
(ELF VA 0x15516f0..0x1551dee), selected relocations, results, output
digests and counterexamples. All comparisons are static.

The first table uses 56-byte entries. On a hit, 0x1551980 derives
the bucket, updates the control byte and its mirror, then decrements
0x64f0150. A nonzero doubled capacity at 0x15519f9 selects the
0x635de30 call with pointer, original capacity and zero. Inferred
label release. Both the miss at 0x155196a and release paths reach
0x1551a1b. The first lock at 0x64f0130 is released before acquiring
0x64f0160, including the slow handoff through 0x1551d11.

The second table scans occupied bits in ascending order starting at
0x1551a84. Each full group advances the reverse row cursor by 1792.
The loop counts original occupied rows in r9 and maintains a separate
live count at 0x64f0180. The 112-byte rows have two keys at offsets
0 and 32. The first bcmp succeeds into erase at 0x1551bc8. Any first
mismatch tries the second key. A second mismatch advances without
erasing. A match on either side removes the row once. No payload
release call appears there. The 48 trailing bytes remain opaque.

## Implementation and comparison

erase.rs takes the primary lookup result as input. It reports a
release argument without freeing memory. Pair equality compares
slice contents, line and all 64 serial bits. Fixtures use the role
site and synthetic ID 7. Five classes per endpoint cover equal bytes
at distinct addresses, wrong line, high ID bit, length and first byte.
The 5 by 5 grid has nine matches, plus a later occupied match at 39.
Empty and deleted slots hold matching dummy rows and must survive.
All four primary outcomes leave 16 pairs and growth 30. The high-bit
capacity is a synthetic branch control.

Each target erase site compares two masks of bytes equal to 255.
check.py derives the constants from both instruction streams and
models BSR and TZCNT, including the explicit high sentinel on the
right. Zero BSR source assumes the preloaded 31 is retained, an
architecture-dependent assumption. Rust counts contiguous nonempty
slots instead. The 1088 cases span 17 left and 16 right distances at
indices 0, 15, 16 and 63, including wrap and mirrored writes.

Both debug and optimized runs matched 1096 output rows each. The
first-only mutation missed four second-only pairs per fixture. The
initial threshold mutation prediction counted 64 boundary rows and
missed four additional pair summaries. The preserved output shows
growth 36 instead of 30. Replay now checks the exact set of 68
changed rows. No positive expectation changed.

## Limitations

This models removal after lookup for 64-bucket fixtures. Lock
contention, initialization, allocator internals, table resizing,
small tables, runtime concurrency and code identity remain open.
No new text registration or gate requested. Next trace successful
wrapper moves of the 40-byte context to the normal owner drop.
