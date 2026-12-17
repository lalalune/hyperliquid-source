# RE-008 · How does a quorum certificate advance the #115 reader?

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `043140db1f03cf49f10d462436a5f385ad28abb3` with the local RE-008
[signature readers](../RE-008-node115-consensus-signature-limbs/README.md).

## Evidence

Change types: non-ui

Test results: [Offline build and test log](validation.txt). The public
[reader tests](../../../src/node115-consensus/tests/certificate_decode.rs)
cover all 256 optional discriminants, short fields, the vector reservation,
count overflow, duplicate rows across both sorting cutovers, retained
counts 64 and 65 and a round trip through the existing block writer.
Inputs are synthetic. No node or visor execution, keys or network access.

Proof of change: [The consensus reader](../../../src/node115-consensus/src/certificate_decode.rs)
now delivers a Certificate, unread suffix and logical charge. The old
[Option comparison](../RE-008-node115-consensus-bincode-decode-and-staking-byte-matches/consensus_decode.rs)
used an error stand-in at the QC boundary. [The independent Rust
implementation](qc.rs) now reads all fields, including the voter collection.
The [report](records.json) gives the complete unlinked caller, offsets of
all differences, target hashes and 75 instruction observations in seven FDEs.

Runtime logs: [validation.txt](validation.txt). Run
`python3 -B research/work-items/RE-008-node115-consensus-qc-reader/replay_qc.py`
from the checkout. [The replay](replay_qc.py) imports the prior Rust
comparison types and checks the bincode 2.0.1 archive identity. It builds
the production crate offline in a fresh directory and links it together
with the actual comparison archive for [differential testing](cases.rs).

## Calls and active state

* The registered parents at 0x4e05180 and 0x232b370 charge and read one
  raw tag. Zero yields None. One calls 0x5968d20 or 0x2e3c2e0 respectively.
  Other bytes produce error variant 5, including the consumed tag. The
  type bytes at 0x917451 and 0x5eb1f5 both name the same optional QC.
  Both instructions at +0xf6 reference 0x451270 with the range 0 through 1.
  Only the first inner path is followed below.
* 0x5968d20 invokes 0x5821250 five times, then 0x5821430 and 0x4de6470.
  The successful fields occupy +0x20, +0x28, +0x30, +0x38 and +0x40,
  followed by a fixed 32-byte hash at +0x48. The voter data occupies the
  first 32 bytes. The failure word at +0 is 0x8000000000000001.
  The public projection preserves the field names already used by the
  [nested verifier](../../../src/node115-nested-certificate-decision/src/certificate.rs).
* 0x4de6470 passes 0x5820e50 in rdx to the 96-byte vector reader at
  0x5825e60. It saves the callback in r14, reads the count through
  0x5821250, then in limited mode checks both the product with 96 and
  the sum with the current charge. Either overflow preserves the charge
  after the count. A sum above the limit stays stored. The first native
  allocation is capped at 0x2aaa rows. The public reader grows on completed
  rows and does not model allocator failure or allocation capacity.
* In limited mode the loop subtracts 96 before every callback. A short
  20-byte address keeps the 20-byte charge without consuming any address
  bytes. At +0xac the row calls 0x542efe0. This signature variant calls
  0x5821540 twice and consumes a final raw recovery byte. Each completed
  row costs 85 logical bytes. Incomplete rows leave later rows reserved.
  With starting charge zero, a two-row certificate must admit 272 at
  reservation and finishes at 250. Unlimited mode preserves the starting
  counter. These results assume the two canonical modes and readable input.
* The [prior sorting evidence](../RE-008-node115-certificate-long-sort/README.md)
  identifies the last original row for each 20-byte address and selects
  the ring for at most 64 retained keys. The production reader reuses
  that implementation. The comparison reverses, stably sorts and keeps
  the first equal row. Neither reader performs signature or stake admission.

## Results and remaining differences

Each clean run compares 27,836 synthetic cases. They cover 97 prefix lengths
with 277 limited budgets and one unlimited case each, 840 marker and
lookahead combinations, 24 normalization and charge cases, and six large
count cases. This establishes agreement between the two local Rust paths
on those cases. Target checks are static.

The 494-byte QC comparison has 433 equal raw bytes and 433 of 466 equal
outside seven PLT32 fields of width four and addend -4. Each destination
is checked against the #115 call, including a shifted-address control.
After applying all seven displacements, 33 instruction bytes still differ.
These include the stack frame size (0x88 versus 0xb8), spill slots, and copy
ordering. Details remain in the report. The 115-byte fixed read matches
without relocation. The 479-byte limb source agrees with its prior object.
The local scalar is 228 bytes versus 229. The local votes implementation
uses different helpers and its extent differs from the target constructor.
The callback, vector and signature paths have instruction evidence only.
No new registry credit or full consensus gate follows from this comparison.
