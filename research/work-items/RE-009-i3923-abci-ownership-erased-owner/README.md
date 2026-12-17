# RE-009 #3923: erased-owner release in materializer exception cleanup

- Component: abci; state serialization/checkpoint ownership, excluding leaf construction and hl-node.
- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference: coordinator snapshot `b659f4b9efc79b7f76fd80ae79360d08b696bdea`, branch `codex/next-ten-13`. No networking or captured execution.
- Claim: complete bounded static function interpretation and independently authored Rust candidates; **full-function extent mismatch**, no identity or gate credit.

## New ownership proof

The prior [unwind-staging packet](../RE-009-i3923-abci-ownership-unwind-staging/README.md)
proved cleanup argument origins but left all 29 callees unresolved. Its first call,
`0x3c2f31b -> 0x3cf0200`, receives the saved **values** from input
`+0x2758` and `+0x2760`, rather than addresses of fields. Replaying that packet
joins these values to a data pointer and metadata pointer consumed by the complete
135-byte FDE `[0x3cf0200,0x3cf0287)`.

Observed behavior:

1. Null data returns without reading metadata. Otherwise metadata word +0 is
   tested, and called as a destructor with the data pointer if nonzero.
2. Metadata +8 (allocation size) is read **after** the destructor returns.
   Zero size suppresses allocation release but does not suppress the destructor.
3. Nonzero size loads metadata +16 (alignment). The outgoing release arguments
   are data, size, and `0` when alignment is at most 16 and at most size;
   otherwise the third argument is the alignment's trailing-zero count.
4. The normal path tail-jumps through GOT `0x64df4a0`. The cleanup path calls
   the same slot, then resumes the original exception through `0x63f0a50`.
   The slot has file value zero; its actual binding is the checked ELF
   `R_X86_64_RELATIVE` addend in observations.json, not the zero file word.
5. The helper's cleanup-only LSDA protects exactly `[+0x18,+0x1d)`, the argument
   move and indirect destructor call, routing to +0x52. Its second row covers
   `[+0x1d,+0x87)` with no landing pad. Eleven instructions in each release
   sequence agree byte-for-byte except the conditional branch displacement.
   Both paths reload size/alignment from the preserved metadata pointer.

Inference: this is compatible with an optional owned trait object; `boxed.rs`
expresses `Option<Box<dyn Erased>>`, while `owner.rs` explicitly models the
observed metadata layout and an RAII allocation guard. The real trait, concrete
vtable, source field name, allocator implementation and allocation provenance
are **not** established. The caller-side saved pair is newly joined to this
callee behavior; the prior observation about disabled_precompiles is not reused.

## Evidence and comparison

All addresses are original ELF VAs. `instructions.tsv` is the complete compact
135-byte helper disassembly, not a whole-binary dump. `observations.json` records
FDE/CIE/LSDA coordinates, hashes, direct and indirect edges, real ELF relocation,
caller provenance, compiler version and results. Boundaries use the repository
FDE parser, complete Capstone decoding and .text membership. The seed catalogue
is empty; the component catalogue assigns state serialization to abci. Searches
of existing ownership packets and the byte-window registry found the argument
mapping but no registered comparison at this function start. This is not an
exhaustive whole-node incoming-xref census.

Two complete independent Rust candidates compile twice with rustc 1.95.0,
`--edition=2021 --crate-type=lib -C opt-level=3 -C panic=unwind
-C codegen-units=1 --emit=obj`. Each produces a reproducible **104-byte** body,
versus the target's **135 bytes**. The compiler outlines allocation cleanup on
unwind, while the target includes it inline. No truncation, padding, byte
transplantation or special LLVM tuning is used. The recorded 82-byte normal-path
prefix has 78/78 equal bytes outside one actual four-byte GOTPCREL relocation;
this is a diagnostic, explicitly **not full-function identity**. All other source
relocations, including the outlined helper and unwind call, remain recorded.
No Cargo graph is invented: these are dependency-free standalone rustc inputs.

The candidate's allocation guard is tested with a recording release stub:
null data/null metadata; zero-size with absent, returning and panicking
destructors; and 135 combinations of sizes around alignment boundaries,
alignments 1 through 2^63, absent/returning/panicking destructors. Some synthetic
size/alignment pairs exercise the branch boundary without claiming valid Rust
allocation layouts. These tests execute only our authored Rust, never captured
instructions or an allocator. A synthetic destructor failure must produce one
destructor event followed by exactly one release event when size is nonzero.
Each unmasked diagnostic byte is independently corrupted and rejected (78 per
candidate); both target release displacements are mutated and rejected by edge
readback. Six LSDA endpoint probes check half-open boundaries. Prior caller
corruption checks are independently replayed as well.

## Reproduce

From the repository root, with Python 3, pyelftools, Capstone 5.0.7, and installed
rustc 1.95.0 (no downloads):

```sh
python3 -B research/work-items/RE-009-i3923-abci-ownership-erased-owner/replay.py
python3 -O -B research/work-items/RE-009-i3923-abci-ownership-erased-owner/replay.py
(cd research/work-items/RE-009-i3923-abci-ownership-erased-owner && sha256sum -c MANIFEST.sha256)
```

No required arguments. Generated objects/test executable go only under ignored
`work/w13-erased-owner/`; replay does not modify evidence. `--record` is an
explicit evidence regeneration option. Builds are sequential, one codegen unit.
`verification.txt` preserves the pre-existing repository verification failure
and exact focused results. No inventory/literal interpretation was changed;
`make reproduce` is not required. Coordinator owns the full suite/catalogue run.

## Limits and next question

This is an ownership/layout interpretation with a compiled counterexample to
full byte identity, not a recovered full serializer or checkpoint implementation.
Assumptions are valid metadata, ordinary SysV preservation and unwinding, and
nonzero valid alignment. Null alignment is excluded by NonZeroUsize/Layout and
is not assigned target semantics. Dynamic vtable targets, release helper body,
its failure behavior, complete source/target LSDA identity, allocator closure,
relocations beyond the selected edges, concurrent mutation and whole-ELF
identity remain open. No crash-persistence or snapshot compatibility claim.
Next: identify the concrete metadata/vtable producing input +0x2760, and close
the outlined-vs-inline unwind comparison without weakening the full-body bound.
