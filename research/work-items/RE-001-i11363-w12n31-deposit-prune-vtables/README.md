# RE-001 / #11363 / #3929: deposit-prune visitor vtables

Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `28db14324bba70fec04fd2692ad2adbec7958044`, coordinator/w12 snapshot.
New independent MIT Rust and static evidence only; no target execution.

## Bounded question and ownership

Rebuild the complete non-text vtable family whose formatting methods emit
`struct variant VoteGlobalAction::SetFinishedDepositVotePruneDuration`.
This is a bridge-facing deposit-retention configuration visitor. Existing
catalogue ownership is **action-wire**, not a newly proven bridge implementation
owner. The label establishes the setting's name, not its execution semantics.
The earlier worker packet covered 18 different bridge visitor labels; this
label and all five tables are outside that packet. Searches for the five table
VAs in existing packet Markdown/Python found no prior comparison. A JSON search
also found only an unrelated input-hex substring in the XXH3 packet. The three
formatter bodies already have text registry entries; no new text credit is
claimed. `focused-seeds.json` preserves only those exact records, authenticated
against the target on replay, without depending on the full changing registry.
No #11389 reader comparison, reserved address, or shared file is touched.

## Observations

All coordinates are ELF virtual addresses; offsets, exact bytes, FDE records,
instruction listings and instruction-boundary-checked LEA references are in
`observations.json`. An exhaustive `.text` pattern scan followed by literal,
instruction and exact FDE validation finds three copies of this literal-only
formatter: `0x292d3b0`, `0x46de030`, `0x53d6810`. Each is exactly 25 bytes.
An exhaustive `.rela.dyn` scan for those method addends finds the entire family:

| Table VA | Method VA |
| --- | --- |
| `0x6425ab0` | `0x292d3b0` |
| `0x643c9f8` | `0x292d3b0` |
| `0x6480c00` | `0x46de030` |
| `0x6490330` | `0x46de030` |
| `0x64a4e20` | `0x53d6810` |

Each complete table is 32 bytes, 8-byte aligned, in `.data.rel.ro`. Its four
words on disk are `[0, 0, 1, 0]`: null drop slot, zero concrete size, concrete
alignment one, and the method relocation slot. The only target relocation is
`R_X86_64_RELATIVE`, symbol zero, at table +24, with the method VA as addend.
The method loads the output data pointer from context +0 and its vtable from
+8, loads the writer callback from vtable +24, supplies the 68-byte literal,
and tail-jumps, preserving the callback result. No formatting flags are read.

## Independent build and comparison

`visitor.rs` uses a real zero-sized Rust type and a one-method trait object;
its exported reference forces the compiler to emit the vtable. No captured
bytes, assembly, hard-coded vtable arrays, or copied inferred source enter the
build. A `repr(C)` context models only the observed two-word writer prefix.
It is **not** asserted to recover the original Rust Formatter type or complete
layout. The writer uses the standard `fmt::Write` interface; exact emitted
instructions validate the selected prefix and dispatch contract.

The replay follows relocations from `DEPOSIT_PRUNE` to the actual compiler
vtable and from its method slot to the actual compiler method. It builds twice
with rustc 1.95.0, edition 2021, opt-level 3, one codegen unit, object output,
and requires byte-identical objects. Exported ZST data is an immediate dangling
pointer; only the fat pointer's vtable word has a relocation. An initial checker
incorrectly expected two export relocations; readelf established one and the
checker was corrected. No target or corruption control was relaxed.

All five unrelocated table payloads compare raw-equal, without masks. Compiler
method relocations are `R_X86_64_64`; target dynamic relocations are
`R_X86_64_RELATIVE`. Binding the emitted method to each validated target copy
makes all four resolved words equal. Relocation encodings themselves differ.
Each complete emitted method is 25 bytes with one real `R_X86_64_PC32`
relocation at +14, addend -4. Resolving that relocation to the observed literal
VA at each target method address makes the full method byte-equal. This is
relocation application, not byte transplantation; no other byte is changed.
No target-positioned linked ELF is produced.

## Replay and controls

From repository root (no arguments required):

```sh
python3 research/work-items/RE-001-i11363-w12n31-deposit-prune-vtables/replay.py
(cd research/work-items/RE-001-i11363-w12n31-deposit-prune-vtables && sha256sum -c MANIFEST.sha256)
```

Requires locally installed rustc 1.95.0, Python, pyelftools and capstone, plus
the authenticated target at `artifacts/node/115/hl-node`. Temporary builds stay
inside the packet and are removed. Replay works from either root or packet
working directory. It executes only its newly built offline Rust tests.
The `--record` option was used once to collect observations; ordinary replay
requires them to agree exactly with a fresh static extraction.

Negative controls change every method/table byte individually, reject shortened
and extended extents, malformed/missing/duplicate relocation metadata and
wrong method bindings, including another same-label target copy. Rust tests
exercise writer limits 0, 1, length-1, length, length+1 and usize::MAX; each
checks result propagation, one writer call, and exact output or failure with
no appended bytes. These are static-contract tests, not target runtime tests.

## Validation and limits

See `replay.log`, `prerequisites.log`, `reproduce.log`, `isolation.log`, and
`tools.txt` for exact results. Replay is additionally run from an isolated
absolute path under the repository with only this packet and the necessary
target, and its object hash is compared with the original-path build.

This closes the selected vtable payload/binding question. Original trait names,
full Formatter layout, settings execution, all writer implementations, enclosing
reader bodies, linked placement and whole-ELF equivalence remain unresolved.
No gate, numerical progress, function coverage or new text credit is requested.
Next question: recover the configuration field's application semantics separately
from this formatting-only family, with its own ownership and target evidence.
