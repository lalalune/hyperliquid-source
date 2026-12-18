# RE-010 #3917: fresh native recursive word-size functions

Component allocation: bridge request ABI / word encoding; dependency semantics,
not a claim of new first-party ethabi code. Target Linux x86-64 hl-node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `d5b5674f36e497e62eba497860bcba06577a1536` (coordinator/w14).
New independently authored Rust and checks are MIT. Static captured-artifact
inspection only; only newly compiled authored fixture executables run.

## New gap closed

The recursive-word-sizes packet retains a safe semantic model whose complete
head/tail compiler extents are 150/221 bytes against 122/240 target bytes, and
whose explicit `expect` overflow calls differ. This packet recovers both native
function shapes with a fresh standalone Rust enum and ordinary checked
arithmetic. It requires no source from another packet or Cargo registry.
Existing registered bridge paths, bridge rebuild packets, relevant caller and
sizing records, and the empty seed catalogue were inspected. Focused records
are retained in `focused-inputs.json`; mutable whole registries are not pinned.
The prior native-raw-writer increment is deliberately not repeated.
No existing source/evidence, generated files, registries, or gates are changed.

## Original evidence and compiler comparison

All addresses are ELF VAs. PT_LOAD translates file offsets; both function file
offsets are VA minus 0x1000. Actual `.eh_frame` FDE sizes and offsets, full CFG
edges, byte hashes, all object RELA records, source and placed bytes, and
bounded original disassembly are retained and checked against the artifact.

| Section | Target extent | Fresh size | Conditional placement |
| --- | --- | ---: | ---: |
| head | `0x169e650..0x169e6ca` | 122 | 122/122 |
| tail | `0x169e6d0..0x169e7c0` | 240 | 240/240 |
| tail switch table | `0x47b784..0x47b798` | 20 | 20/20 |

Two fresh objects are identical. Compiler flags are in `replay.py`: Rust 1.95.0,
edition 2021, opt-level 3, overflow-checks=yes, repository path remapping.
Builds are sequential. The object is generated from `sizes.rs`, never from
captured bytes. No inline assembly, byte transplantation, padding, trimming or
normalization masks. Only actual PC32, PLT32 and GOTPCREL fields are placed
with `S + value + A - P`. All other bytes must match exactly. The exported
fixture reachability wrapper is not part of the comparison denominator.

The initial wildcard-arm experiment is retained as a negative compiler result:
it has the same 122-byte head extent but different non-relocation instructions.
Explicit arms for all three dynamic variants reproduce the original range
check. This observes optimizer sensitivity; it does not recover original source
spelling. The two tail-to-head calls and five table entries resolve to the
compared sections. Self recursion is already resolved by rustc.

The add/multiply panic GOT slots `0x64df520`/`0x64df870` are authenticated via
ELF RELATIVE records to 25-byte FDEs at `0x1681da0`/`0x1681dc0`. Callee hashes
are retained, but these helpers are not freshly rebuilt here. Five source
Location operands are placed at target-selected addresses; their source and
original 24-byte records and source data relocations are retained. The data
**differs**. Thus 362/362 is conditional function-body equality, not raw object,
independently recovered placement, panic metadata, unwind or whole-ELF identity.
The table's 20 bytes are a separate data denominator. No additional coverage
credit is requested for functions already dependency-attributed elsewhere.

Disjoint caller FDEs `0x169e1d0..0x169e342` and
`0x169e350..0x169e59b` are hashed and four exact direct xrefs are checked:
`0x169e205`, `0x169e232`, `0x169e3b3`, `0x169e3c4`. These bind the recovered
pair to the existing serializer and allocation path, not general bridge state.

## Semantics and ownership limits

The independent enum has five variants, size 32 and alignment 8. Generated
instructions agree on tag +0, scalar +4, child pointer +16 and child count +24.
The fixture driver constructs and owns ordinary Rust vectors; leaf pointers
are opaque dangling sentinels and never dereferenced. Only initialized enum
values are accepted. No forged native vectors, cycles or invalid tags are
executed. The compiler-specific representation is not a stable Rust ABI promise.

Observed head semantics: tag 0 multiplies count by 32; tag 1 sums child heads;
tags 2..4 return 32. Tail: tags 0/1 return zero without visiting children;
tag 2 multiplies count by 32; tag 3 sums each child head then tail; tag 4 adds
an initial 32. Multiplication and each addition check u32 overflow. Names and
ethabi ownership interpretation remain inferences grounded in earlier callers;
the machine operations, extent and branch layout are observations.

6,061 deterministic fixtures cover all variants, empty and 1/2/3/7/16/33-child
groups, every exceptional leaf position, every pair of boundary leaves, counts
around 0x07ffffff, u32::MAX, depths through 128 and 1,000 generated trees.
The Python integer oracle applies the observed dispatch and u32 limit, including
skipped overflowing children. 2,214 cases have an overflowing projection.
Four compiled mutants (stride 31, missing array length word, omitted child head,
and skipped first child) fail 4,694 / 1,033 / 3,035 / 2,845 fixtures.
349 comparison controls change every non-relocation source byte, shift each
relocation destination in both directions, or truncate each section.
These are authored behavior and static integrity controls, not target execution.

## Reproduce and validation

From repository root, with no required arguments:

```sh
python3 research/work-items/RE-010-i3917-bridge-rebuild-native-size-pair/replay.py
make doctor verify > work/worker32/doctor-verify.log 2>&1
make reproduce > work/worker32/reproduce.log 2>&1
git diff --check
```

Requires Python 3 with pyelftools and capstone, and installed rustc 1.95.0.
No network or Cargo build needed. MANIFEST.sha256 protects packet inputs;
replay checks the full artifact digest, original FDEs and all saved results.
`--record` is an authoring mode for initial output only. Normal replay writes
only ignored work outputs. `validation.txt` records actual final checks,
including a second absolute repository-shaped path containing only this packet
and the target artifact. No historical Git objects or shared source required.
Coordinator owns full suite and catalogue checks.

Remaining gaps: target panic Location contents and placement, panic-helper
rebuild, source/target unwind metadata, allocation/destruction integration of
the owning enum, original crate/link context, bridge and whole-ELF identity.
No full-scope gate change. Next bounded question is whether panic-location
metadata can be reconstructed independently of compared operand destinations.
