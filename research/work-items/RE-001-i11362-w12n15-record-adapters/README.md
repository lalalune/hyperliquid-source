# RE-001 / #11362 / #3929: three record-to-status adapters

Worker 15; new packet only. Component question: action-wire inventory versus
exchange handler continuations. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The exact checkout base, focused owner rows, inventory rows, nine function hashes,
FDE records, xrefs and Location records are in `records.json`. New code is MIT.
No shared registry, implementation, owner table or previous evidence was edited.

## New result and attribution

The previously uncompared functions below are complete, small control-flow
adapters, not serializers. Their inventory rows say
`action_wire_bracketed_residual`; the owner table repeats that inventory as a
**lead**, with no source or type evidence. This packet replaces that premise
with a checked call graph and a complete conditional forwarding model.

| Adapter ELF VA | End, exclusive | Forwarded handler | Direct caller |
| --- | --- | --- | --- |
| `0x28fbb90` | `0x28fbbf6` | `0x2c25160` | `0x2c39080` |
| `0x57a4430` | `0x57a4496` | `0x555bee0` | `0x5592650` |
| `0x57a44a0` | `0x57a4506` | `0x555ad20` | `0x558d4c0` |

Each caller has two decoded direct call sites. Their exact sites are recorded.
The first caller contains `l1/src/exchange/impl_abstraction.rs:279:28`; all
three contain `l1/src/dex_registry/clearinghouses.rs:11:29`. All three handlers
contain `l1/src/spot_meta.rs:119:33` and `:590:25` plus indexmap Locations.
These are decoded RIP-relative references into relocated Location structures,
not string proximity. No adapter itself contains a source or type string.

**Ownership verdict:** action-wire bracketing is unsupported as function-level
source attribution. This family is an exchange/clearinghouse continuation lead;
its exact defining component and Rust type remain unresolved. Do not promote
it to proved exchange or assets: caller identity and inlined callee Locations
cannot establish that. The spot-metadata callees are already assets leads in
the owner table, while their inventory is exchange. We make no registry move.

The prior `RE-010-node115-user-outcome` packet describes `0x2c39080` and leaves
`0x2c25160` balance application open. It does not reconstruct these three
adapters. Existing location-edge packets cover the cited surrounding Locations;
they are independently replayed here as context, not claimed as new findings.
Repository-wide address searches found inventory/residual/twin ledgers for the
adapters, but no existing semantic recovery. None of the worker's earlier
`0x1d98190` cleanup work or reserved addresses is reused.

## Observed CFG, representation and ABI

All three extents are 102 bytes, completely decoded from their FDE entry, with
returns inside that extent and `int3` immediately after it. There are two
conditional branches, two calls and no unresolved computed branch inside an
adapter. `target-disassembly.txt` preserves the complete bodies. ELF VAs are
used throughout, not guessed runtime addresses.

1. Load the 64-bit word at input RDX + 0. If it equals 3, return AL = 37
   (`0x25`) without reading the payload or calling another function.
2. Otherwise load the byte at input + 8. Compare **ECX**, the low 32 bits of
   the word, with 4. If equal, return that byte without calling a handler.
3. Otherwise place the word at stack + 8 and the byte at stack + 16, then
   copy 215 bytes from input + 9 to stack + 17. Together these operations copy
   all 224 bytes. The import relocation at `0x64df508` is type 6, symbol
   `memcpy`; it is not a guessed allocator or custom helper.
4. Call the family-specific handler with original RSI in RDI, original RDI
   in RSI, and the copied record address in RDX. Return its AL unchanged.

`Record { tag: u64, payload: [u8; 216] }` names an **opaque representation**;
`tag` is our descriptive label. This is not a recovered Rust enum declaration,
and values 3/4 are not assigned invented variant names. The distinction between
full-width and low-word comparisons is observable in the instructions even
though production-valid discriminants remain unknown. Payload internal types,
ownership/destruction requirements and the original calling convention beyond
the observed registers are unresolved.

The static family comparison masks only the two call displacements: body
byte offsets [68,72) and [84,88). Everything else agrees across the three
adapters. This comparison relates target functions to each other; it is not a
reconstruction match. Call destinations are checked separately and differ for
the forwarded handlers. No candidate-to-target comparison uses masks.

## Independent implementation and actual comparison

`model.rs` implements all adapter branches with three external handler slots.
It copies into distinct local storage and preserves the original input if a
handler mutates that copy. The slots are explicitly unresolved continuations,
not replacement implementations of balance application. The C ABI is used for
a reproducible observed-register model, not asserted to recover Rust ABI types.
The model requires a valid, aligned, initialized 224-byte record; it does not
invent error behavior for invalid pointers or claim full native ownership safety.

Rust 1.95.0, edition 2024, opt-level 3, panic abort, library object output:
all three compiled bodies are **90 bytes versus 102 target bytes**, and each
full-body comparison is unequal. `compiler-disassembly.txt` records the output
and relocations. The candidate copies 224 bytes with one memcpy, schedules the
branches differently, and uses external handler GOT calls. No padding,
truncation, assembly transplantation or source identity claim is used. Two
independent compilations produce identical objects in each replay. These
standalone packet-only functions need no Cargo dependencies or fabricated lock.

One Rust test exercises 180 cases across all three functions: each branch,
byte endpoints 0/255 and interior values, tag endpoints, upper-word tag 3/4
controls, all payload offsets, swapped contexts, copied-buffer isolation,
callback suppression and callback return propagation. The expected behavior
comes from static instruction analysis; **no target differential execution**
is performed. Three deliberately corrupted Rust variants must fail: changing
37 to 36, replacing the low-word comparison with full-width equality, and
reversing the handler arguments. Each byte of each adapter body is independently
flipped and rejected by the pinned body check. These corruption controls test
the evidence checks and model tests, not arbitrary target error handling.

## Reproduce

Run at repository root; no arguments, history, network or shared crate needed:

```sh
python3 research/work-items/RE-001-i11362-w12n15-record-adapters/replay.py
(cd research/work-items/RE-001-i11362-w12n15-record-adapters && sha256sum -c MANIFEST.sha256)
```

Requirements: the exact target at `artifacts/node/115/hl-node`, Python with
Capstone and pyelftools, and installed Rust 1.95.0. `tools.json` pins observed
tool versions. The replay reads the captured ELF as data, verifies its full
SHA-256, focused FDE extents and body hashes, instruction landmarks, branch
edges, memcpy import, Location structures and all instruction-validated E8
calls to the adapters. Indirect caller edges and code without FDEs are not
claimed closed. It executes only newly compiled MIT test programs. It disables
core files for deliberate test failures; no artifacts executable is run.

The second replay uses an isolated root at
`work/RE-001-i11362-w12n15-isolated`, containing only this packet and a copied
#115 artifact. It resolves every path from its own file location. Required
inputs are the focused records, model and target, not a whole registry or
historical Git objects. The two replay logs retain actual results.

## Limits and next question

This is a bounded adapter recovery with an honest negative compiled comparison.
It does not close the multi-function handler family, identify the opaque type,
implement any of the three handler continuations, or prove component ownership.
No numerical coverage credit, milestone or equivalence claim is requested.
Next: recover the producer of the 224-byte record (the caller's slot
`0x64e7b88`) and its valid discriminants, then establish the handler's consuming
ownership contract before integrating an independently named type.

## Validation results

- `make doctor verify`: passed before analysis; analysis ready, exact rebuild
  not ready, Ghidra unavailable. Binutils/Capstone static inspection used.
- Both no-argument replays passed: nine FDE/body checks, six direct edges,
  eighteen Location edges, 180 Rust cases, 306 target-byte mutations rejected,
  three Rust mutations rejected, and two deterministic builds per replay.
- `make reproduce`: passed; raw output is `reproduce.log`.
- `make catalogue-check`: failed with `Stale catalogue:
  research/catalogue/byte-coverage.json; run make catalogue`. The generated
  shared catalogue was not edited or regenerated. This packet changes no
  registration or catalogue input. The failure does not validate a catalogue.
- Full `make test` was not run: this is packet-only static work; focused tests
  execute only the independently authored Rust, with no captured execution.
