# RE-008 · What does the attachment callback at 0x4e04e90 return?

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3` with the local RE-008
[bundle comparisons](../RE-008-node115-consensus-bundle-fields/README.md).

## Evidence

Change types: non-ui

Test results: [Offline build and test log](validation.txt). Three Rust
tests exercise 24,448 synthetic prefix and charge combinations, all 256
byte values and six payload lengths up to 65,535. The comparison uses
the [existing attachment reader](../../../src/node115-attachment-reader/lib.rs)
at count one, checking the ID, payload, active error, cursor and charge.
[Cases](cases.rs) include short hash and blob reads, the invalid integer
fast and slow branches, nonminimal lengths and arithmetic overflow.

Proof of change: [The Rust callback](attach.rs) and its byte reader
produce two complete source sections. [Raw bytes](bodies.bin) and
[comparison records](records.json) retain the unlinked source,
relocation offsets, symbols, helper bindings and unequal nested readers.
The [prior state analysis](../RE-005-node115-attachment-reader-state/README.md)
established the shared reader and row lifetime. Its public projection
uses Arc of a slice. This comparison tests the more specific ownership
layout Arc of a Vec of bytes.

Runtime logs: [validation.txt](validation.txt). From the checkout run
`python3 -B research/work-items/RE-008-node115-consensus-attachment-reader/replay_attachment.py`.
[The replay](replay_attachment.py) builds only the allocator package and
dependencies from the offline RE-002 lock. It reuses the RE-005 comparison
types and checks the cache identity of bincode 2.0.1. Rust 1.95.0 uses PIE,
ThinLTO, 16 codegen units, optimization level 3, overflow checks and SLP
vectorization disabled. These are comparison settings. Only the independent
Rust test executable runs. The replay reads the object files saved from that
build. No captured executable, chain access, keys or public networking.

## Callback and child bindings

The registered optional field reader at 0x4e052f0 loads the row callback
into RDX at +0x6a and calls 0x5824840 at +0x76. The vector saves the
callback in R14 and the reader in R15. In limited mode it refunds 40
before calling R14 at +0x145. It takes the pointer at row offset 32
from the slot at RSP+0x38. Zero selects the failed-row path.

At +0x17 the row calls the existing 32-byte reader 0x5821430. The new
build reproduces that 115-byte reader exactly. At +0x55 it places
0x5b56950 in RDX for 0x5824b60 at +0x64. The latter specializes the
vector to a bulk byte copy. A test supplies a callback that would panic
if invoked. Once the blob succeeds the row requests 40 bytes, stores
two counts of one at offsets 0 and 8, and places the three blob words
at offsets 16, 24 and 32. The returned row consists of the ID and a
pointer to this allocation. This supports the layout model without
establishing source names or a stable Rust ABI.

The replay follows the three RELATIVE slots at 0x64df480, 0x64df490 and
0x64df4a0 to the registered malloc, allocation failure and sized free
bodies. The call to 0x63f0a50 goes through the PLT to the JUMP_SLOT at
0x64ee178 for _Unwind_Resume. The nested reader separately binds the u64
reader, raw vector error handler, calloc and memcpy. The GLOB_DAT at
0x64df508 supplies memcpy. External runtime code remains outside scope.

| Complete #115 FDE | Raw equal | Equal outside RELAs | Resolved at #115 addresses |
| --- | ---: | ---: | ---: |
| 0x4e04e90 | 271/296 | 268/268 | 296/296 |
| 0x5b56950 | 89/89 | 89/89 | 89/89 |

Only the seven four-byte PC-relative relocation fields are masked.
Changing any one displacement breaks fixed-layout equality. An opcode
change fails even with masking. The 248-byte blob reader has a different
limit load and cursor update from the 249-byte target. The local scalar
is 226 bytes against 229. Neither contributes a new match. The replay
checks the older registered scalar separately. Among the frozen 300 direct
references only the attachment row advances coverage, to 276 functions
and 104,322 of 121,063 bytes. The callback is nested. The outer vector,
other direct helpers, data layout and full linked image remain open.

## Replaying the linked helpers

The [Linux recheck](reconciliation.log) uses main
`6db0590d1e0349cead3be882449011d09258651d` and the 16 selected RE-008
entries from `aa3f809232a9bc21b84802f8733004e7b913e34c`. The original
reader treated a null relocation list as a pointer. This stopped the
attachment, blob and ordered writer comparisons after eight common
helpers received fully linked registrations. [The helper check](linked_inputs.py)
compares all bytes of each linked helper to the authenticated target
and retains the original object checks for the remaining inputs.

The five attachment helper hashes in records.json describe the older
object sections. Their source digests, original relocation lists and
target digests are verified independently of the linked bytes. At
0x141e251 the linked row has a different identifier. The replay requires
the current identifier before reporting the historical one. The log
includes 13 single-byte corruption controls for the two checks. No
archived records, comparison fields or original tests were regenerated.
