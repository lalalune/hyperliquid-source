# RE-010 exchange stake cursor and multiplier tables

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Can the cursor prefix and post-helper operations identified in
[RE-001](../RE-001-stake-cursor-115/) be recovered as one compiled function?
The [Rust probe](cursor.rs) uses the production exchange crate's
`StakeRequirement` and `STAKE_REQUIREMENT_TABLE`. The caller supplies the
out-of-line count result. No source or generated data from the target is
embedded in the compiled function.

## Observations

All three functions reference 0x64914f0, resolving to
`l1/src/exchange/stake_requirement.rs` line 5, column 62. For each function
the collector has two direct calls, at offsets 0x20 and 0x118. The
[verifier](verify.py) decodes the complete FDEs for these functions,
collectors, count helpers and cleanup helpers. The incoming calls and
return and failure paths corroborate the unwind extents.

| Cursor extent | Collector | Chain byte | Count | Cleanup | Table |
| --- | --- | --- | --- | --- | --- |
| 0x294ceb0..0x294cfbe | 0x235a050 | +0xb9a | 0x2c58c70 | 0x29ec3c0 | 0x602d1c |
| 0x543ef80..0x543f08b | 0x5b9c890 | +0x170a | 0x5b05740 | 0x5630000 | 0x64ab8b0 |
| 0x543ffc0..0x54400cb | 0x5b7a610 | +0xb9a | 0x5b05e00 | 0x5630000 | 0x64ab8b0 |

The two checked additions guard the cursor write. The old front index and
the sum with the back count determine exhaustion. Each live index adds
one unit when the extra category matches, saturating on carry. The chain
column selects the price for a checked multiply. A successful product
drops the unused 0xc5 error and returns 1 with the product in RDX. Overflow
drops a previous live error before storing 0xc5 and returning 0. Exhaustion
returns 2. Only the product arm exposes the word in the Rust projection.

The first table has signed offsets relative to its base. The second has
four relocated pointers. Both index rows 0x457d00, 0x457b00, 0x457f00,
0x457d00 in that order. The verifier follows the object relocations through
both source tables and compares all four observed u64 words of each row.

## Evidence

- Change types: non-ui
- Test results: [bindings.json](bindings.json) includes 1,943 cases per
  function. Each has 820 products, 645 multiplication failures, 452
  exhausted cursors and 26 pre-write overflow guards. The Rust comparison
  checks the cursor, live payload, error slot and status. The count provider
  checks the category, address and override flag. The interpreter uses the
  real cleanup routine for 0xc5. A panic is compared at the diagnostic
  boundary and encoded as 3 in the test output only.
- Proof of change: [unlinked streams](rebuilt.hex) and
  [complete target streams, relocation records and negative builds](bindings.json).
  Two builds agree. Raw agreement is 245/270, 243/267 and 243/267.
  All 720 bytes outside 21 four-byte PC32, PLT32 and GOTPCREL operands
  agree. Every operand is checked for its source role and target destination,
  including both destructor calls, the location, the add overflow diagnostic
  and the PLT import for unwinding. Each body rejects ten instruction
  mutations, seven changed destinations and a changed source price.
- Runtime logs: [offline checks](validation.txt). The comparison executes
  the independently compiled Rust probe. No captured program was run.

## Reproduction and limits

Run `python3 -B research/work-items/RE-010-node115-exchange-cursor/verify.py`
from the root with Python 3.14, rustc 1.95.0 and cached dependencies. Input,
target and Rust streams are under `work/exchange115/cursor-<va>.*`.
Run `sha256sum -c MANIFEST.sha256` inside this directory.

One instantiation of the generic cursor emits a relative table. The paired
build shares an absolute table. The probe keeps the callback signature
through a function pointer. The compiler's default branch folding produced
273, 270 and 270 bytes. Limiting LLVM tail merging to two predecessors
reproduced the short error exit. That is a reproducible probe option,
with no inference about the native build profile.

The error carrier constrains the slot size and niche. Its opaque cleanup,
the count provider and the field after the chain byte are probe contracts.
The actual helper bodies have different extents. The probe location differs
from the target location. The count input includes synthetic extreme values
for the multiplication boundaries without a reachability claim. The
[stake input replay](../RE-010-node115-exchange-stake-inputs/) and the
[transition replay](../RE-010-node115-exchange-transitions/) exercise the
first collector with its actual count callee on selected states. Unknown
error variants, other chain bytes, unwinding, helper identity, original
source structure, whole-module identity and whole-ELF placement remain open.

## Catalogue replay

Registering the three cursor bodies exposed a stale pointer to the evidence
for RE-009 database shard guards. `make catalogue` stopped at the digest
check before comparing the new exchange rows. The existing registry and
packet verifier were sufficient to diagnose the issue. The packet verifier
reproduced the current records from the local release objects and checked
the routes, negative controls and complete rebuilt stream. All 26 referenced
records retained their registered target, extent, source offset, source and
target hashes and relocation qualification. The only change for that packet
was the shared registry's evidence digest. [validation.txt](validation.txt)
preserves both hashes. The evidence files and storage credits were untouched.
Concurrent checkpoint properties and block read updates settled before the
successful regeneration. There was no relaxation of the catalogue checks.
