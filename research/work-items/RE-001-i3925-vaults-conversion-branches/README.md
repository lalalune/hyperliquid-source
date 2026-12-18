# RE-001 #3925: conversion branches and wrapped-ring replay

Component: vaults, lower-address slice. Target: Linux x86-64 Node #115,
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline: `b0a24774a4`; independently authored MIT Rust candidate.
No external inferred source is used.

## Bounded question and result

Can the conversion at ELF VA `0x3694920..0x3694ba9` be rebuilt with its explicit
error-2 consistency branch, while preserving the target-derived arithmetic
outcomes when either store crosses a physical ring boundary?

The candidate passes **6,849 comparisons per clean build**, using 761 existing
target-derived rows and all nine combinations of tree, contiguous ring and
wrapped ring. Tests assert an actual second physical slice for wrapped rings
with more than one element. This extends the prior test's four layout pairs.
Both Rust 1.95.0 offline locked release builds produce the same 617-byte body.
The target is 649 bytes: **extent mismatch, zero identity credit**. No window is
registered, no relocation is placed or masked, and no acceptance gate changes.

## Reproduce

From the repository root:

```sh
python3 research/work-items/RE-001-i3925-vaults-conversion-branches/verify.py
cargo +1.95.0 test --offline --locked --manifest-path research/work-items/RE-001-i3925-vaults-conversion-branches/Cargo.toml
```

The verifier uses two fresh target directories, compiles with `--release
--emit=obj -C codegen-units=1`, compares the full body and RELA records, and runs
the vector test in each build. It requires the exact target digest, FDE extents,
five call/branch byte witnesses and the existing fixture digest. Only newly
compiled Rust executes; target inspection is static. `--write` refreshes the
candidate and records, never the target or existing fixtures.

Three source mutations (scale, rounding and lane selection) must first compile
and then fail the vector test. `offline.log` retains those failures as expected
negative controls. `candidate.bin` is extracted from the source-built object,
not placed target code; `records.json` retains all three unqualified RELAs.
`target.asm` is bounded GNU objdump Intel-syntax output. The verifier imports
only the existing ELF object parser from the rmp-serialize packet.

## Observations and inferences

The FDE is 649 bytes. Direct calls at `0x36949d9` and `0x3694acb` reach the
reserve and token ring searches `0x4556410` and `0x455b7b0`; the indirect call
at `0x3694b3d` uses division slot `0x64dfaf8`. The caller at `0x44a9687`
reaches the subject FDE. Higher addresses are context witnesses only, not new
reconstruction targets or claimed windows.

The target's `Err(2)` store at `0x3694b87` follows the zero-shares/nonzero-result
check. `amount.rs` retains that condition. For valid inputs and correct
unsigned multiplication/division it is unreachable: zero shares produce zero
product, quotient and remainder on both rounding sides. Its machine branch
is observed; reachability under corrupted arithmetic or invalid memory is
not claimed. The prior extra-term packet reports the same unvisited branch.

The fixture is reused unchanged from
`RE-010-node115-vault-extra-term-vectors` (SHA-256
`08017a5c520c12078c9b6bb051872fdaf30f2f1958f3d4211e8524a55c962d8b`).
It includes missing reserves/users, both lanes, floor/ceil boundaries and u64
overflow. This packet checks its hash rather than rerunning the interpreter.

## Remaining gaps

The ring/tree representations are Rust logical stores, not a proof of target
memory layout. Caller ABI, helper code, target GOT binding, unwind metadata,
branch layout and full byte identity remain unqualified. Shared collection
and division helpers earn no first-party credit. The candidate duplicates a
bounded semantic model for comparison and is not integrated into a node.

Next: explain the 32-byte extent difference and verify every helper/literal
binding before attempting a relocation-qualified comparison. Vaults remains
3/4 gates; the whole-component denominator remains open.

## Repository checks

`make doctor` found Rust 1.95.0 and native objdump; Ghidra was unavailable.
`make reproduce` passed; the registry overlap check passed without edits.
`make verify` after syncing failed on an unrelated existing manifest digest
for `RE-001-i11358-w11n11-metadata-content-gate/repository-test.log.gz`.
`make catalogue-check` reported stale `research/catalogue/components.json`;
regeneration showed unrelated risk component additions and was not retained.
The full 3,400-file `make test` was started; it has no completed result here.
These limitations are retained in `validation.log`, not reported as passes.
