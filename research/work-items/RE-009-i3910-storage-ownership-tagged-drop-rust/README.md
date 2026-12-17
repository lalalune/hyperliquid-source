# RE-009 #3910: complete tagged-word cleanup Rust candidate

Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base/reference: `432db8c93`. Component: storage/snapshot callers of shared
cleanup; exclusive storage ownership and original domain type names are unknown.
New code is independently authored MIT from recorded machine-level contracts.
No imported or inferred source was copied. Static target inspection only.

## Selection and new result

The preceding worker packets recovered dispatch and LSDA ownership but explicitly
left Rust implementation and compilation unmeasured. Latest main already compares
the lowest caller `0x22b7510` (2099 bytes), under the info-api component.
The next shared parent `0x2308120` routes to `0x2308f50` at the direct call
`0x23082d2` and direct tail `0x23082c9`. This packet implements that complete
209-byte child contract, including cleanup after a callback unwinds. It does not
repeat the previous classification-only result as a new binary discovery.

Overlap review: `git log --all --grep=3910`, current byte-window registry,
selector-drop, nested352, box194-unwind, snapshot-selectors-rust, and
span-record-cleanup packets. No current Rust source or registered comparison
was found for `0x2308f50`. Earlier worker commits remain preserved. Digest-bound
seed candidates are empty. No literal/inventory interpretation supplies bounds.

## Observed contract and independently authored implementation

All coordinates are original ELF VAs. Actual FDE: `[0x2308f50,0x2309021)`;
209 bytes, SHA-256 recorded in `comparison.json`. `target.tsv` retains every
instruction and original bytes. The predecessor replay re-reads actual FDE,
LSDA, allocator relocation and parent/selector edges on every new replay.
It also independently cross-checks Capstone instruction starts with GNU objdump.

`helper.rs` implements the entire normal and callback-unwind contract:

- Only low tag 1 enters cleanup; tags 0, 2, 3 return without payload reads.
- Subtract one from the tagged word to obtain a 24-byte wrapper. Cache its
  payload at +0 and metadata at +8 before calling metadata[0], when nonnull.
- After callback return or unwind, read metadata size +8. Zero skips payload
  release. Otherwise read alignment +16; flags are zero for alignment <=16
  and <=size, otherwise its trailing-zero count.
- Release the payload first when sized, then the wrapper with size 24, flags 0.
  The wrapper's third qword is unread. Rust RAII propagates callback panic
  after these two releases; it does not call the callback again.

The target callback protected range is `[0x2308f8e,0x2308f93)`, action 0,
landing pad `0x2308fda`; `_Unwind_Resume@plt` is called at `0x230901c`.
All four payload/wrapper release sites resolve to slot `0x64df4a0`, RELATIVE
addend `0x635de30`. The source declares the release boundary as a non-unwinding
C function and callback as a Rust function pointer that may unwind. These are
ABI assumptions grounded in the local instructions, not allocator closure.
Wrapper/metadata names are inferred. Original type identity is unresolved.

## Build, comparison and tests

From repository root, without arguments:

```sh
python3 -B research/work-items/RE-009-i3910-storage-ownership-tagged-drop-rust/replay.py
```

Replay writes only disposable directories under ignored `work/`; no tracked
file is rewritten. Requires installed Python, Capstone, pyelftools, GNU objdump,
and pinned rustc 1.95.0 (59807616e), LLVM 22.1.2, Linux x86-64. It uses the
existing MIT ELF/FDE readers and immutable box194-unwind contract checker.
No dependency download, Cargo graph, target execution or instruction emulation.
No new dependencies; direct rustc builds are serial (one build job).

Two fresh absolute build paths produce byte-identical complete object files.
Both builds run the independently authored tests at opt levels 0 and 3 with
panic=unwind. Each run covers 2,112 cleanup cases (11 sizes, 64 power-of-two
alignments, absent/normal/unwinding callbacks), 15 inactive boundary words,
layout offsets, and a callback that changes metadata size/alignment. Release
traces check pointer, size, flags and ordering, including actual source-level
panic propagation caught by the harness. Only synthetic test-owned objects
are used. The release stub records effects; it does not actually deallocate.

Four fresh compiled mutations must exit 101: wrong tag, wrong flags predicate,
skipping all release during unwind, and wrong wrapper release size. The wrong
tag mutant runs only valid wrapper fixtures, avoiding invalid-pointer access.
The prior binary checker additionally rejects 68 LSDA corruptions and checks
8 protected-range boundaries and 268 tagged-word classifications.

`comparison.json` compares complete target and compiled extents, retains all
source text-section hashes and linker relocations, and reports **raw_equal=false**.
Candidate entry is 156 bytes plus a 73-byte outlined cleanup; target is one
209-byte FDE. `source-disassembly.txt` retains the actual candidate instructions
and unresolved relocation sites. No normalization, masking, byte transplantation,
truncation, padding, registration or identity credit. The outlined helper and
unwind structure are a measured code-generation difference, not a hidden match.

## Validation and remaining gaps

`offline.log` is the actual passing replay. `validation.txt` records initial
`make doctor verify`, versions and freshness. The final full suite/catalogue is
assigned to the coordinator. No shared files or gates change. This packet adds
a complete bounded Rust cleanup implementation and target-grounded tests, not
full snapshot, ownership-graph, allocator or whole-node equivalence.

Preconditions: readable input; for tag 1, a valid live aligned wrapper, payload
and metadata; valid nonzero power-of-two allocation alignment; non-throwing
release. Arbitrary tag-1 integers are not valid inputs. Tests with very large
sizes/alignments validate argument arithmetic against a recording release stub,
not feasibility of such allocations. Concrete metadata/callback constructors,
original Rust type, allocator/unwinder implementations and actual production
callback behavior remain open. Source and target are not executed differentially.
Next: bind a concrete constructor/metadata object reaching this child and recover
the parent's complete dispatch as Rust without treating tested traces as identity.
