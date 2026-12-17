# RE-009 · Checked archive header and body offsets

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3` plus local storage work.

## Where does the checked transaction vector start?

The 0x378-byte block size alone hid an incorrect field order. In the
wire form the hash follows the 0x300-byte header and transactions start at
+0x320. At 0x176cc20 the node copies the header, stores 2 and 1 at +0x300
and +0x308, fills +0x309..+0x329 with the supplied hash and places the
0x48-byte body at +0x330. The release at 0x230e6e0 independently uses
+0x330, +0x378, +0x390 and +0x3a8 on normal and exceptional paths.
Both range result cleanup and range processing call this release.

Grouping the initialized OnceCell with the header in archive-block/checked.rs
reproduces these offsets. The type name and grouping are inferred. This
is specific to the pinned compiler and dependency graph. The public
accessors, digest comparison and wire format are unchanged. The regression
test failed with +0x300 before this change. The object comparisons for
conversion and admission changed only in nine and fourteen displacements
respectively. Neither function matches in full.

## What matches?

Two Rust core drop specializations are reached via the row's exceptional
cleanup. Four live row implementations in the linked probe give two pairs
of call sites. The probe also contains other inlining choices. For each
pair the verifier requires the correct vector field, callee and full FDE,
including non-relocated bytes in both object and linked Rust code.

| Vector | Node FDE | Bytes | Raw equal | RELA operands |
| --- | --- | ---: | ---: | ---: |
| Receipts | 0x2315060..0x2315120 | 192 | 168 | 6 |
| System transactions | 0x2312560..0x23125be | 94 | 79 | 4 |

Only four-byte PC-relative call and GOT operands are masked. The verifier
binds their symbols and target destinations, including the unwind import.
Each byte was challenged separately. The receipt element destructor
0x2310540 differs despite equal 239-byte extents. The inner system drop at
0x2327e80 is 173 bytes versus 431. No credit for them, the enclosing row,
already registered callees or first-party functions. Storage identity stays open.

## Evidence

Change types: non-ui

Test results: Run `bash research/work-items/RE-009-node115-archive-header-layout/check.sh`
at the repository root with the offline inputs in
[archive joins](../RE-009-node115-archive-joins/check.sh).
Rust 1.95.0, Capstone 5.0.7, saved ELF objects and the linked block-join
binary. The script also runs the admission and task verifiers.

Proof of change: [Offline test and comparison excerpts](validation.txt)
include the old failure and debug and release passes. No captured node
execution. The earlier admission, pinned-block-value, stored-archive-errors,
archive-joins and archive-task-ownership packets retain pre-header.json
where records changed, and pre-header.hex where bytes changed. Use those
records first when reversing the prior symbol histories. The stored error
probe now exposes the full encoder in both builds. Its old forwarding
stub is retained in the prior records and the encoder is counted once.

## Replay inputs

This packet pins the original [before and after excerpts](admission/) from the admission probe at `aa3f809232a9bc21b84802f8733004e7b913e34c`. The [join probe](../RE-009-node115-archive-joins/README.md) builds the unchanged admission source as its second executable. This avoids replacing the existing admission evidence. The [report comparison](../RE-009-node115-archive-joins/replay.py) preserves the original object bytes, masks and failure classifications.
