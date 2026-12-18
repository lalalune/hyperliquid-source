# RE-001 #3906 · PerpDex annotation map

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 6c7e8e3fb0 with the level and NoVoter comparators from
this lane. Can a typed Rust map account for both the copied-byte and
JSON sequence branches of the annotation reader, including cleanup?

## Evidence

[annotations.py](annotations.py) checks ELF virtual addresses against
the authenticated input, decodes the unwind records, and checks the
direct calls. Both parents reference the contiguous bytes
`perp_to_annotationstruct PerpDex with 4 elements` at the loads at
0x19ff453 and 0x1ee8dc6. In 0x19fd1b0, calls at 0x19fd611 and
0x19ff019 reach 0x1c28a60. In 0x1ee7330, calls at 0x1ee77f3 and
0x1ee8811 reach 0x2d5c5d0.

| Access | Call site | Complete FDE [start, end) | Tuple reader | Raw equal | Equal outside fields |
|---|---|---|---|---:|---:|
| Copied byte | 0x1c28f58 | [0x27fe5b0, 0x27fe9a8) | 0x2651a00 | 953/1016 | 952/952 |
| JSON sequence | 0x2d5c6c1 | [0x28051c0, 0x28054b0) | 0x1dcea10 | 706/752 | 704/704 |

Both insertion paths multiply the row index by 120 (0x27fe678,
0x2805235). The first limits initial allocation to 8738 rows at
0x27fe5d8, the quotient of 1 MiB and 120. The tuple error vtables at
0x64347d0 and 0x64218f8 have size zero, alignment one and slot +24
relocated to 0x26a13d0, which references `a tuple of size 2`. The byte
arm passes one u8 to a rejection path. This does not demonstrate a
successful tuple decode from that byte. At 0x1dceb87 the JSON tuple
reader calls 0x1f58e60 for the value.

## Implementation and comparison

[The probe](src/lib.rs) uses the MIT wave 5 SmallMap with RE-008
alt_state_decode Perp and Annotation. The field identity, stride and
tuple paths support this specialization. Original type names, field
aliases and crate boundaries remain inferences.

An eight-unit map-only control produced a 1012-byte copied-byte visitor and
a 752-byte JSON visitor with only 700/704 non-field bytes equal.
Both error loops called pair cleanup. The four-unit build with a separate row vector decoder
reproduces the eight-byte pointer advance at 0x27fe904 and 0x28053b1
before the value drop at 0x230ac20. The unwind paths instead drop
a whole pair through 0x2783680 and the vector through 0x2775140.
The JSON element reader uses another Annotation drop at 0x1dae0d0.
All three 189-byte drops are resolved through source sections or
exact symbols, including ThinLTO suffixes.

Two clean locked builds reproduce [the two bodies](bodies.bin).
Zero raw-equal visitors, 1659/1768 raw bytes, 1656/1656 equal outside
28 four-byte PC32, PLT32 and GOTPCREL relocations with addend -4.
[census.json](census.json) retains source and target hashes, raw
differences, operands, CFI and 64 LSDA bytes. Entry, stride, value
offset and last call opcode mutations fail in each visitor. Redirecting
each relocation passes the byte mask and fails destination verification.

[Offline output](offline.log) also compares the two tuple readers, the
four cleanups described above, the 428-byte builder at 0x2dae0d0,
deque shrink at 0x24d11e0 and the raw-equal 354-byte insertion sort
at 0x26d2c80. The builder compares adjacent keys 120 bytes apart and
branches on the 64-row limit. A change to 65 fails comparison. The
JSON Result drop at 0x1d9c810 and deque guard and cleanup at 0x2489250,
0x2ddd150 and 0x24f9a60 also compare outside relocation fields. The
builder calls a second vector drop at 0x2dd7cb0. The two 95-byte drops
share one body shape and both destinations, with six linked bytes
differing across the two displacements. No helper or sibling credit.

## Separate sorting and collector control

The four-unit probe has unequal extents for the B-tree collector
at 0x23ac460 (3784 vs 380) and stable sort entry at 0x3703c70
(245 vs 252). The log gives unmasked full hashes. In the eight-unit
control, the following six helpers match outside their relocation
fields. These comparisons use distinct objects from the registered
visitors. No combined build is established.

| #115 start | Role | Raw equal | Equal outside fields |
|---|---|---:|---:|
| 0x22c5af0 | Vec collection | 339/367 | 335/335 |
| 0x1d03e90 | B-tree node bulk build | 3233/3368 | 3232/3232 |
| 0x2829380 | Vec iterator cleanup | 92/100 | 92/92 |
| 0x3703c70 | Stable sort entry | 221/252 | 220/220 |
| 0x3e8a600 | Drift sort | 1892/1916 | 1892/1892 |
| 0x4245030 | Stable quicksort | 1914/1956 | 1912/1912 |

The collector calls the first two at 0x23ac476 and 0x23ac535.
The sort slot at 0x64e8608 resolves to 0x3703c70. Its call at
0x3703d23 reaches 0x3e8a600, which uses 0x64ea2d0 for quicksort.
The 252-byte twin behind 0x64e5590 also passes the mask but calls
0x3e59970 instead. It is excluded.

Downstream targets of the tuple, deque and collection helpers have
weaker checks. The full annotation reader, remaining map arms,
allocation, collector, sorting dependencies, data, vtables, CIE and
linked ELF identity stay open. Next test whether the collector
inlines the bulk build in the four-unit probe. No gate changes.

## Reproduce

Run at repository root on Linux x86-64 with cached locked dependencies.
[check.sh](check.sh) reports tool versions, builds twice with
rustc 1.95.0 and ThinLTO, then reads the ELF objects and node statically.
Neither binary is executed.

```sh
p=research/work-items/RE-001-node115-perp-annotation-27fe5b0
bash "$p/check.sh" >work/perp-annotation.log
cmp work/perp-annotation.log "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
