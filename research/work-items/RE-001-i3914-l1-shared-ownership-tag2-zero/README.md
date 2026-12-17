# RE-001 #3914: tag-2 sweep helper zero-result contract

- Component: l1-shared; cross-cutting caller ownership of agent removal.
- Target: Linux x86-64 hl-node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Baseline: `9970f1b7234730a42e53ff6623f951e7f199c0fe`.
- Fetched/reviewed main: `a3b36188d87ce1d2586de20425b261b58850664f`.
- Status: static observations plus an independently authored conditional Rust
  model. No full function identity, target execution, or gate change.

## Missing proof resolved

The preceding sweep-selection packet left all five numeric helper results
opaque. This packet resolves tag 2's caller-side zero/nonzero and failure
contract, including dispatch, data layout and three helper ABIs. It does not
assign business names to those helpers or claim that a zero result proves an
absent account. The existing gate-callee packet identifies the shared scaling
callee but does not recover this caller's control flow. The existing
loc-edge-2c32d64 packet covers one panic Location, not tag dispatch or zero paths.

The actual FDE is `[0x2c32960,0x2c3323d)` (2,269 bytes). All addresses are
link-time ELF VAs; records.json supplies file offsets and full-body hashes.
The entry takes context in RDI, an 8-bit tag in SIL, and key pointer in RDX.
A signed-relative 32-bit table at `0x60a778` has these five entries:

| Tag | Target block |
| --- | --- |
| 0 | `0x2c3298b` |
| 1 | `0x2c32dc7` |
| 2 | `0x2c32cb4` |
| 3 | `0x2c32d7b` |
| 4 | `0x2c32be0` |

Only the caller-established 0..4 tags are in scope; invalid tags are not tested.
The selection callback's own FDE `[0x24e5f90,0x24e61af)` is revalidated:
`mov esi,2` at `0x24e6054`, call at `0x24e605c`, full RAX test at
`0x24e6061`, and nonzero branch to key retention at `0x24e6064`.

## Tag 2 observations and conditional interpretation

Write `index = u64(context+0x88)`; names here describe offsets, not source types.

1. If `u32(context+0x80) != 1`, return zero without calling any helper.
2. Copy the complete 20-byte key to the stack. Call `0x3c3bf50`, via
   slot `0x64e7b50`, with `(context+0xd88, &key_copy, 1)`.
   Select its RDX payload iff AL bit 0 is set; otherwise select zero.
3. If index is zero, return the selected **unsigned** payload divided by 100.
   The instructions shift by 2, multiply by `0x28f5c28f5c28f5c3`, and shift
   the high product by 2. The checker proves this quotient for all u64 inputs:
   with `n=x>>2`, `25*m-2^66=11` and `(2^62-1)*11 < 2^66`, even remainder
   24 cannot carry into an extra quotient. Thus 1..99 also return zero.
4. Otherwise call `0x3bf61d0`, slot `0x64e78d0`, with
   `(context+0x80, index, context+0x3ad8)`. Zero RAX returns zero.
5. For nonzero RAX, call `0x434f790`, slot `0x64e71b8`, with
   `(selected_payload, index, previous_RAX, 0, context+0x90)`.
   Select its RDX iff AL bit 0 is set; otherwise select zero.
6. Index 1 tests this selected result as signed: a negative value reaches
   the panic call at `0x2c32d75`; a nonnegative value returns unchanged.
7. Other indices are checked **unsigned** against `u64(context+0xb8)`.
   Out-of-range reaches the panic call at `0x2c3313f`, even if step 5
   selected zero. Otherwise the metadata row is
   `u64(context+0xb0) + index*0x158`.
8. If row `+0x40` is the u64 value 4 and the u32 reached through the pointer
   at row `+0x38` equals `0x45505948` (the four bytes `48 59 50 45`), use
   the same signed check as index 1. No full string or business identity is
   inferred from this four-byte comparison. Other metadata returns
   `min_unsigned(result, 10_000_000_000_000_000)`.

Consequences: a missing first lookup does not itself short-circuit nonzero
indices; a failed scaling gate does not bypass metadata bounds checking;
and sign-bit-set helper payloads on the ordinary metadata path clamp to
10^16, whereas the special metadata path reaches the negative-result panic.
Those sign-bit and noncanonical flag controls test observed machine contracts,
not a claim that well-typed application state produces them. The checked
panic slots resolve respectively to `0x1680c30` and `0x1680c10`; their
nonreturning interpretation is supported by the prior panic/gate evidence.

## Replay and comparison

From the assigned repository root:

```sh
python3 -B research/work-items/RE-001-i3914-l1-shared-ownership-tag2-zero/check.py
(cd research/work-items/RE-001-i3914-l1-shared-ownership-tag2-zero && sha256sum -c MANIFEST.sha256)
```

Requirements: Python 3.12, Capstone 5.0.7, pyelftools, GNU readelf 2.42,
and the pinned rustc 1.95.0. The checker authenticates the ELF, decodes the
whole helper and caller FDEs, checks actual readelf FDE boundaries, resolves
five symbol-zero R_X86_64_RELATIVE call slots, authenticates the table and
four-byte data constant, and checks 51 reviewed instruction contracts.
Compact original instructions and bytes are in observations.asm; records.json
also records the caller xref, addresses, hashes, case and output hashes.

A branch walk through decoded tag-2 instructions uses explicit symbolic helper
results. It does not execute or emulate captured code. Separately authored
model.rs uses ordinary division and unsigned min. Both rustc `-C opt-level=0`
and `-C opt-level=2`, edition 2021, match the 22,136 path/arithmetic fixtures
(including 5,108 division vectors). Builds run sequentially and write only to
ignored work/worker39-tag2. There is no Cargo graph, dependency substitution,
normalized byte comparison, or claimed source/target machine-code identity.

Controls cover mode mismatch; indices 0, 1, length-1, length, and U64_MAX;
low-bit helper tags 0, 1, 2, 3; zero/nonzero rate; both metadata tests;
99/100/101; cap-1/cap/cap+1; signed boundaries and U64_MAX. The reciprocal
inequality covers the whole u64 division domain beyond sampled fixtures.
51 independently changed instruction encodings and five table-entry mutations
are rejected with whole-ELF digest checks bypassed for these controls. Two
shifted/truncated helper FDE ranges are rejected. offline.log is actual output.

## Validation, overlap and gaps

`make doctor verify` and `make reproduce` passed; validation.txt records exact
commands, versions and outcomes. Verbose logs remain under ignored work/.
The first Rust compile failed on cast/comparison parentheses; that authored
syntax error was fixed, then both builds and the full packet replay passed.
The prior fetch obstacle is resolved: the single authorized fetch succeeded.
No checkout, merge, pull, reset, rebase, push, or external service was used.

Inspected the existing sweep-selection, gate-callee, loc-edge-2c32d64 and
mapped-inventory evidence, the empty seed catalogue and byte catalogue (no
window starting at this helper). A focused `git grep` of fetched main found
only the prior location/gate README references to this helper; the diff of
L1 ownership paths showed no overlapping new packet. Existing packets and
commits remain intact. Full suite/catalogue validation belongs to the coordinator.

Assumptions: valid context and metadata pointers, the five valid dispatch tags,
normal returning helper calls, and helper results represented as explicit
inputs. The packet resolves the caller contract, not the semantic range of
those results. Helper implementations, other tag bodies, all other callers,
metadata ownership/business identity, unwind behavior and full component
identity remain open. Next resolve the zero/nonzero output of `0x3bf61d0`
for the context/index supplied here. No acceptance gate changes requested.
