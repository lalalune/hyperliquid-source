# RE-001 #3906: peer-map collection, complete compiler comparison

Foundation; Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline and input digests: [provenance.json](provenance.json).
Static comparison only; no acceptance gate or whole-component identity claim.

## New result

The highest-address direct collection callee of the prior scalar/peer removal
study is `0x5ba66c0`. Its 641-byte complete FDE was still relocation-qualified
in the refreshed catalogue (`node115-alt-l1map-library-5ba66c0`). This packet
resolves all fourteen compiler fields and compares **641/641 bytes exactly**.
It does not claim 641 newly discovered bytes or original nominal value types.
The independent retention probe instantiates the existing MIT `node115-base`
implementation with `u64` keys and `i64` values; the emitted collection helpers
are licensed Rust alloc code (MIT OR Apache-2.0).

The prior unplaced collector agrees at 593/641 byte positions. The remaining
48 differences are inside fourteen four-byte ET_REL fields, not instruction
changes. Five PLT32 fields call the actual same-build iterator symbol; one
calls reserve; two name `_Unwind_Resume`. Six GOTPCREL fields name allocation,
deallocation, reserve failure and cleanup panic endpoints. Applying those
relocations yields an unmasked full-body match. No instruction transplantation,
clipping, padding, assembly replacement or non-relocation normalization is used.

| Complete ELF VA interval | Role | Before / extent | After |
| --- | --- | ---: | ---: |
| 0x5ba66c0–0x5ba6941 | New collector comparison | 593 / 641 | 641 |
| 0x51db960–0x51dbd0a | Actual called iterator | 906 / 938 | 938 |
| 0x5963a10–0x5963a9e | Actual called reserve | 132 / 142 | 142 |
| 0x5963650–0x5963739 | Reserve's allocation-result helper | 221 / 233 | 233 |

The latter three bodies are dependency validation, **not new coverage**.
The unresolved allocator and panic implementations remain beyond this bounded
comparison. Their GOT slots and existing endpoint addresses are checked;
no allocator execution, live node execution or external effects are tested.

## Evidence and limits

The caller at `0x4ddda90–0x4dddcf5` is recompiled from the existing removal
implementation. Its actual compiler relocation at +327 names the collector;
the target call at `0x4dddbd6` reaches `0x5ba66c0`. The caller remains a
relocation-qualified check, not a newly linked parent result. This selects
the peer collector instead of the instruction-compatible scalar copy at
`0x5b86cf0`. Prior pending scalar iterator/tree packets are neither modified
nor prerequisites of this replay.

All four bodies use exact target FDE extents and complete compiler function
sections. Capstone decodes every byte, and each direct local branch reaches
an instruction boundary in the same FDE. The iterator's two Location objects
are checked through compiler data relocations, including string addends,
path bytes, length, line and column. The reserve and finish helpers come from
the same build, not archived substitute bodies. [observations.json](observations.json)
retains original collector instruction bytes, file coordinates, original
source bytes and hashes, all operand bindings, and all four comparison results.

Placement is conditional on the recorded #115 callee/slot bindings. It is
not a prediction of the original linker layout or proof of unique placement.
The supplied endpoints are checked against actual target relocations and
calls. Full CIE/LSDA equivalence, indirect caller completeness, original
compiler partition, original types, allocator internals and whole-ELF identity
remain open. Ten codegen units reproduce this context, not the original build
configuration. The earlier eight-unit iterator mismatch remains valid.

Controls mutate every one of 1,838 non-field bytes and 116 operand bytes,
reject 29 changed destinations, check eight extent changes and reject four
interior entrypoints. Operand corruption passes the old mask and fails the
new full-byte comparison. Two fresh probe builds must reproduce the complete
observations; no target executable or probe executable runs.

## Reproduce

From repository root, Linux x86-64, cached locked dependencies, Rust 1.95.0
(LLVM 22.1.2), Python 3 and Capstone:

```sh
bash research/work-items/RE-001-i3906-foundation-rebuild-peer-collect/replay.sh
```

No arguments; writes only ignored `work/`. Cargo uses offline locked builds,
at most two jobs, ThinLTO and overflow checks; the probe additionally uses
PIE relocation, optimization level 3, ten codegen units and saved objects.
The replay compiles the existing source dependency and allocator package,
then two independent probe outputs. `check.py` rejects differences from the
retained observations, including every unmasked linked byte.

Resumed `make doctor verify`, `make reproduce`, and both fresh probe builds
passed; compact output is retained in [validation.log](validation.log).
Python 3.12.3 and Capstone 5.0.7 decoded the complete measured bodies. Full-suite/catalogue
checks and registration remain coordinator-owned. Optional Ghidra and the
original compiler environment are not required by this replay. No shared
registry, old evidence, imported source or acceptance gate is edited.

Next question: independently place the peer removal parent's other callees
and exception metadata; this packet closes only its collection edge.
