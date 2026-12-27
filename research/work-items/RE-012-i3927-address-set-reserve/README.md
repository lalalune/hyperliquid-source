# RE-012 #3927 | Address-set reserve call at 0x22bd429

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [first address-set build](../RE-001-node115-address-set-rebuilds/README.md)
reproduced the collector outside relocation fields. Its reserve function
was 127 bytes, against 142 in the image. [Allocation wave 1](../RE-002-i11390-rust-alloc-relocations-wave1/README.md)
therefore left the four-byte PLT32 operand at +698 unresolved in record 446.
The partial row and original object remain in the prior candidate chain in
`research/byte-windows/re-001-node115-address-set-rebuilds.json`.

## What changed

At 0x22bd229 the caller takes a count from +0x40 of the iterator. If it
exceeds the capacity in r15, the branch at 0x22bd270 reaches 0x22bd417.
The call passes the vector at rsp+8, zero length, the count in rdx,
alignment 1 and size 20. On return it reloads the pointer and length.
The reserve function checks for zero element size and compares the size
against 1,025 to select its minimum capacity.

[The rebuild](rebuild.py) copies the existing mapped Rust harness to a
temporary directory and takes two additional Vec::reserve function
pointers in main. One element type has zero size, the other has size 2,048
and alignment 32. These are compiler inputs only. The original collector
and its 20-byte element type are unchanged. With a byte-aligned 2,048-byte
array the reserve function was 142 bytes but finish_grow was still 206
bytes. Increasing the alignment produced the 233-byte growth function.

| Function | Start | Bytes equal after placement | Fields |
| --- | --- | ---: | ---: |
| Set collector | 0x22bd170 | 993/993 | 20 |
| do_reserve_and_handle | 0x231e050 | 142/142 | 3 |
| finish_grow | 0x231dc90 | 233/233 | 4 |

The build follows the actual Rust object symbols at +698 and then +96.
The verifier compares the collector's unplaced bytes and all relocation
signatures with the earlier object, ignoring the per-build LLVM suffix
on symbol names. The earlier 19 field assignments are retained. A second
collector at 0x22b9bf0 binds the same reserve symbol at +698. The
[separate allocation comparison](../RE-002-node115-sort-reverse-link/README.md)
supplies the finish_grow address and error and allocator slots. Each
field receives the signed displacement from its end. Each placed body,
unwind program, augmentation and exception table is then checked against
the corresponding FDE. No bytes are masked in the final comparison.

Only offsets 698 through 700 differ from the previous collector. The high
byte of the displacement remains zero. These are bindings to a measured
image. The input types and link order of the original build remain unknown.
Only the 993-byte foundation rust-alloc row changes. No duplicate helper
credit or component gate changes are requested.

## Evidence

Change types: non-ui

Test results: [Offline log](offline.log) covers both Rust builds and the
13 focused tests, including code, unwind, symbol, addend and length controls.
The original probe reported nine inapplicable controls.

Proof of change: Run
`python3 -B research/work-items/RE-012-i3927-address-set-reserve/rebuild.py --rebuild`
from the repository root to compile with the existing locked offline
dependencies. Omitting the flag replays the [three objects](objects.json).
The [comparison](comparison.json) records the prior 990/993 result and
the digests of all three placed bodies.

Runtime logs: [Static replay and offline build output](offline.log).
Neither the captured executable nor the compiled harness was run.
