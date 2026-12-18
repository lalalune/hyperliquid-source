# RE-004 #3908 • Spot order batch and its unwind paths

Assets, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 11a90bc37e. All intervals are ELF virtual addresses with
exclusive end. Subtract 4096 for .text file offsets. Static analysis only.

The 601-byte collector at **0x2359710 qualifies** in the orders.rs
build. It is the sole new assets window. The companion batch.rs build
keeps the poll and tree drain in one compilation and isolates a
landing-pad mismatch in an alternative collector.

## Which iterator owns the books when collection fails?

In [spot preprocessing](../RE-010-node115-exchange-spot-preprocess/),
the [pair filter](../RE-004-node115-spot-pair-books/) call at 0x2bb350a
feeds one route into the join at 0x2bb355f. The call at 0x2bb35d7
passes the iterator at stack+0x150 and result storage at stack+0x40.
The next instruction reads the count at stack+0x50.

In 0x2359710..0x2359969, 0x235972c polls the incoming iterator.
A tag other than one produces an empty vector and releases the original
state. On success the collector allocates four 16-byte entries, stores
the first, then copies 744 bytes of iterator state to stack+0x50.
0x23597cc polls that local copy. Each further hit appends two words,
reserving one entry when full at 0x2359803. The iterator is dropped
before the completed vector moves into the return slot.

The target and orders.rs LSDA distinguish two pairs of cleanup entries. All offsets
below are relative to 0x2359710 and use the call-site record start.

| Operation | Start | Target pad | batch.rs pad |
| --- | ---: | ---: | ---: |
| First poll | 23 | 518 | 516 |
| Allocation error | 443 | 490 | 516 |
| Later poll | 182 | 539 | 535 |
| Reserve | 221 | 537 | 535 (within start 182) |

At +490 an EB 1A jumps to +518. At +537 an EB 00 jumps to +539.
Consequently each pair converges. The first pair drops the original
iterator via 0x235991c. The second pair drops the copy via 0x2359933
and releases the partial output if capacity is nonzero. Both calls
reach the newly rebuilt 0x22fe930. Its first two guards test the
pointer at +0x2b0 and capacity at +0x2c0. The free size is capacity
times 16. It then calls the inner destructor at offsets 0 and 344,
including a second-half cleanup if the first destructor unwinds.
Ownership, book descriptors and order IDs are interpretations supported
by the [iterator probe](../RE-004-node115-spot-iterator-compiled/).

## Compiled comparison

[orders.rs](orders.rs) collects an Iterator over the existing spot stream.
At +0x21 and +0xc1 the target compares a dword tag against one before
loading a pair of words at +8. The explicit Rust boundary adapter uses
those offsets. The inactive payload is zeroed in the adapter and is never
read by the collector. The adapter supplies the logical role of 0x22b3d40
at both call sites. The adapter itself is a different body (62 bytes).
The 447-byte poll is compared separately in the companion build. This
is a remaining call-target integration gap. Using a plain Option in a
scratch build gave a byte comparison to zero on the first poll, changing
three non-relocation bytes. The orders.rs build also sets the cold
inlining threshold to zero so the reserve call stays out of line.

| Complete FDE | Raw equal | Relocation fields | Non-field differences |
| --- | ---: | ---: | ---: |
| 0x2359710..0x2359969 | 509/601 | 23 | 0 |

The verifier uses the observed call graph of the alternative build,
checks symbols and places all 23 four-byte displacements. The placed
collector equals #115. No other FDE matches with that mask. Changing
either tag to zero fails comparison. Both builds of orders.rs agree
on CFI, the 14 call-site rows and action record with the target.

[batch.rs](batch.rs) adds the collection and a scoped append to the MIT
iterator probe. replay.sh includes that Rust file after removing the
module comment and its main. The initial push uses a four-element
vector. Later pushes reserve before initializing one spare slot and
increasing the length. Taking the generic collector's address preserves
the return ABI. The anchors are probe choices. The tests include first
and later poll panics and check exactly one drop, empty input and growth.

**The batch.rs alternative remains unqualified.** This probe has 597 bytes versus 601,
432 equal raw positions in the common extent. The first 461 bytes
through UD2 agree with 12 references placed. CFI agrees excluding
trailing zero padding. The remaining cleanup sequences differ by the
two jumps above and displacement changes. The diagnostic compares
instruction mnemonics and non-control operands after identifying the
two jumps, and checks all 23 reference destinations independently.
The raw tail, distinct LSDA records and difference offsets remain in
[census.json](census.json). This diagnostic supplies no window credit.

| Connected complete FDE | Raw equal | Fields |
| --- | ---: | ---: |
| 0x22fe930..0x22fe999, outer drop | 84/105 | 6 |
| 0x22b3d40..0x22b3eff, next | 412/447 | 10 |
| 0x2315e80..0x2316480, inner poll | 1464/1536 | 21 |
| 0x2313440..0x2313526, inner drop | 203/230 | 8 |
| 0x2444c50..0x2444f92, tree drain | 802/834 | 8 |
| 0x231e050..0x231e0de, reserve | 130/142 | 3 |
| 0x231dc90..0x231dd79, grow | 217/233 | 4 |

Both builds give identical records. [bodies.bin](bodies.bin) concatenates
the final collector followed by eight unplaced batch.rs STT_FUNC sections in record order. The seven complete
comparisons agree after placing their 60 four-byte PC32, PLT32 or GOTPCREL
fields with addend -4. CFI excluding trailing zero padding and LSDA headers
through the call-site records agree. For the two destructors, action index one also agrees through
the empty exception specification (SLEB -1, next zero, zero at the
type base). In the collector the same action follows a shorter call-site
table. Its type base is +84 versus +88 in the target. Personality code
and unreferenced data beyond those entries remain open. Controls reject each misplaced reference,
one-byte shifts and low-bit edits at every byte of the seven placed bodies.
The outer destructor has one masked FDE hit. It is Rust drop glue.
The other six comparisons reconnect already studied dependencies in one
build, including the 834-byte tree drain previously measured at 751 bytes.
These seven companions receive no new registry or gate credit.

No vtable references were observed in these bodies. Diagnostic locations
refer to different source files in the probe. The tree-only converter
at 0x23e0c90 and linear map search at 0x26f5c10 are incomplete models
(427/601 and 93/244 bytes by length). Transitive helper and ELF identity
remain open. Next integrate the complete poll directly into the matching build
while preserving both tag tests and the four distinct landing pads.

## Reproduce

Linux x86-64, Python 3.12, Capstone 5.0.7, pyelftools 0.33, Rust 1.95.0,
ThinLTO, four codegen units, inline thresholds 225 and 480, opt-level 3,
cold threshold zero for orders.rs only, overflow checks and locked vendored jemallocator 0.6.0. Only independent
Rust tests execute. See [offline.log](offline.log). From repository root

```sh
p=research/work-items/RE-004-node115-spot-order-batch
bash "$p/replay.sh" >work/spot-order-batch.log
cmp work/spot-order-batch.log "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x2359710 --stop-address=0x2359969 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x22fe930 --stop-address=0x22fe999 artifacts/node/115/hl-node
make verify catalogue-check
```
