# RE-005 #3929 · Long sorts in the decoded QC and proof maps

Serialization and its Rust core callees. Linux x86-64 node #115,
artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 9b52d0fd7b, integrated via c69f331a27. Static analysis only. Can one build reproduce
the long sorts reached by the decoded vector and the tree constructor
while preserving the [QC row comparison](../RE-005-node115-serialization-qc-row-chain/)?

## Evidence

ELF VAs, exclusive ends from the target FDEs checked against the frame
header. At 0x4de6470 the field at +384 references slot 0x64e88d8.
The same function calls 0x515d480 through the +174 field. That tree
constructor references slot 0x64e51b0 at +348. Both slots have
R_X86_64_RELATIVE records. Following the two compiler symbols and
the two target branches in parallel gives these paths.

| Function | Vector path | Tree path |
| --- | --- | --- |
| driftsort_main | 0x4f39140..0x4f39237 | 0x4f3ab90..0x4f3ac87 |
| drift sort | 0x4fab020..0x4fab781 | 0x4f57800..0x4f57f61 |
| quicksort slot | 0x64eb988 | 0x64eb428 |
| stable quicksort | 0x4ec1a80..0x4ec2286 | 0x4e78210..0x4e78a16 |

At 0x4f3914b..0x4f3917c the scratch count is the largest of 48,
ceil(n/2) and min(n, 83,333). The shift and LEA scale by 96.
At 0x4f391d4 the comparison against 65 sets the eager flag for
64 and clears it for 65 before the call at 0x4f391e5. See the
[certificate study](../RE-008-node115-certificate-long-sort/) for
the vector path's stability and duplicate semantics.

Each drift calls its own slot at fields +401, +1217, +1331 and +1867.
Each quicksort references that same slot at +1161 and its own drift
at +1973. The two +65 calls reach 0x53fe830..0x53ff2e3. Distinct
compiled small-sort symbols have the same bytes and fields there.
Both +266 calls reach one pivot at 0x4e62f90..0x4e6305b. Its fixed
recursive calls at +62, +84 and +110 reach the start. The load
at 0x4e63006 supplies r12 for two indirect memcmp calls. The third
call at 0x4e6303a uses the same 0x64dfb50 slot directly. All three
use length 20. Both panic Locations and the panic literal in each
quicksort are checked against the target data.

## Implementation and controls

[sort.py](sort.py) builds the prior decoder with its 16-unit support
library, then recompiles the same Rust support source with four and
five codegen units. Each variant recompiles the 16-unit caller with
the same fork rlib. Only four units reproduce all eight sort bodies
among these three configurations. Sixteen produced 221-byte wrappers
against 247. Five retains the matching wrappers and drifts but emits
2,070-byte quicksorts against 2,054 and 224-byte pivots against 203.
This establishes a sufficient partition for the harness. The node's
original crate boundaries and type names remain unknown.

[records.json](records.json) indexes [bodies.bin](bodies.bin), records
all fields, frame programs and negative sections. The four-unit build
retains all 17 prior matches, including the two finish_grow instances
at one target address. The checker allows a private LLVM suffix change
there. It checks the new PC32, PLT32 and GOTPCREL fields as four zero
bytes with addend −4 and verifies every target displacement. It rejects
one bit flip at every sort byte, truncations, frame mutations and six
cross-path field swaps. Each pair in the table shares unplaced bytes
but differs at its destinations. The shared pivot and small sort count
once each.

[offline.log](offline.log) records 11,001/11,322 raw sort bytes and
10,994/10,994 outside 82 fields. Across 25 disjoint FDEs 19,336/19,977
match raw and 19,281/19,281 outside 174 fields. All eight sort frames
match. In the union 24 pass the frame checks including 1,120 CFA and
207 LSDA bytes. These comparisons overlap existing windows and add no
registry credit. No gate changes.

## Paired proof map

The [wide map](../RE-005-node115-serialization-wide-maps/) at 0x4de6040
has the same +384 and +174 fields, reaching slot 0x64e8668 and the
0x51599d0 tree constructor. Its +348 field references slot 0x64e58d0.
[proof.py](proof.py) follows both paths in a second build.

| Function | Vector path | Tree path |
| --- | --- | --- |
| driftsort_main | 0x4f3b530..0x4f3b627 | 0x36f7cd0..0x36f7dc7 |
| drift sort | 0x4f52f10..0x4f53671 | 0x3e026b0..0x3e02e11 |
| quicksort slot | 0x64eb950 | 0x64e9950 |
| stable quicksort | 0x4ebeca0..0x4ebf4a6 | 0x42467b0..0x4246fc6 |
| pivot | 0x4e62f90..0x4e6305b | 0x435a190..0x435a270 |
| small sort | 0x53fe830..0x53ff2e3 | 0x43798c0..0x437a373 |

The vector path shares the QC pivot and small sort. The tree's
224-byte pivot has three PLT32 recursion fields at +76, +102 and
+132. The 2,070-byte caller reaches it at +274. The tree's second
small sort uses the same unplaced bytes, imports and destinations
as the first. Swapping only those destinations cannot distinguish
them. The direct calls and FDEs distinguish the two addresses.
The wrapper and drift pairs reject the four cross-path field swaps.

The comparison splits the prior support source into two rlibs.
Three codegen units host the proof and signature types, their
vector sorts and signature push. Six units host both tree consumers
and proof push. Five units for the latter produce a 2,054-byte
quicksort, a 203-byte pivot and an 88-byte grow_one at 0x43bbdb0
against 2,070, 224 and 100. Caller settings stay unchanged.
The reported type names and partition are comparison hypotheses.

[proof.json](proof.json) and [proof.bin](proof.bin) preserve the 16
prior bodies, two input readers and ten sort matches. The sorts have 13,914/14,301 raw
bytes and 13,905/13,905 outside 99 fields. All ten sort frames pass.
The 28 FDEs have 22,365/23,087 raw bytes, 22,307/22,307 fixed and 27
matching frames. The reader at 0x5826110 retains the extra five LSDA
bytes and a different refund Location.

[proof_row.rs](proof_row.rs) uses the QC fork's fixed read and triple
decoder. The map's +16 field selects 0x542bfd0..0x542c28e, formerly
509 bytes against 702. The new callback matches 693/702 raw and
690/690 fixed. Its +25 call field reaches 0x581fec0..0x581ff4d,
141/141 raw, before +86 and +212 reach 0x5821540. The first pair
element decodes the address directly in the tuple expression.
Binding it to a local first, with the same tree build, gives 700
bytes with fields +25, +89 and +215. Both signatures are inferred.
See the [tuple study](../RE-005-node115-serialization-vote-triples/)
for charge and short-read behavior. These comparisons don't establish
signature validation.

Across the two builds the verifier requires identical compiler and
target body hashes, field offsets and destinations at every repeated
VA. The resulting 40 disjoint extents have 26 distinct compiler hashes,
32,959/34,054 raw bytes and 32,874/32,874 outside 295 fields. These
totals describe the two builds together. They do not measure a linked
node or award new first-party bytes.

## Reproduce

From the repository root, Linux x86-64, Python 3.12.3, Capstone 5.0.7,
rustc 1.95.0 (59807616e), edition 2021, opt-level 3, checked overflow,
v0 symbols and ThinLTO. Use the cached peer-entry lock dependencies
for the frozen offline four-job tikv-jemallocator 0.6.0 build. The
script compares two fresh runs with the record. Initial capture used
--write. No target or compiled probe is executed.

~~~sh
p=research/work-items/RE-005-node115-serialization-qc-sort-chain
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/sort.py" >work/qc-sort-chain.log
cmp "$p/offline.log" work/qc-sort-chain.log
python3 -B research/work-items/RE-008-node115-certificate-long-sort/verify.py
python3 -B research/work-items/RE-008-node115-certificate-long-sort/proof_checks.py
~~~

## Remaining gaps

The 0x5825e60 vector has the prior five extra LSDA bytes and a
different refund Location. The limb reader still emits 338 bytes
against 479 at 0x5821540. Next test whether the collector and the
scalar can be reproduced together. Allocator, panic and runtime
import bodies, final placement and integrated identity remain open.
