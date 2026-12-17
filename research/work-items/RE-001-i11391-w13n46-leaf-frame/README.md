# RE-001 #11391 / #3929: independent leaf frame-pointer experiment

Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component: foundation/build provenance, with **unresolved source ownership**.
Baseline commit is recorded in `target.json`. New source and analysis are MIT.
Only this packet changes; no registration, numerical credit or gate is requested.

## Question and selection

Can paired rustc 1.95.0 builds distinguish forced frame pointers on a previously
uncompared complete leaf interval, with a second uncovered interval as holdout?
The prior CFA-policy packet measured unwind state but left Rust flags unknown.
This experiment adds an independent Rust candidate and a whole-body comparison;
it does not repeat startup, CRT, risk, or the prior CFA census.

`selection.json` preserves only the two relevant rows from the foundation owner
and residual ledgers. They call ownership open. A baseline check of the root
byte-window registry plus all declared shards found no overlapping registered
window at either interval. Address searches found residual/owner/twin listings,
not a compiled comparison. These are selection observations at the recorded
baseline, not assertions about future registry contents. No existing source,
manifest dependency, shared crate, catalogue or imported evidence is modified.

## Static observations

All addresses below are ELF VAs, before load bias. `target.json` records complete
body bytes, file offsets, hashes, exact FDE/CIE records and decoded instructions.
Both ranges consist of straight-line instructions ending in RET; neither calls
helpers or references out-of-line data. Matching candidate STT_FUNC extents and
FDE endpoints reinforce the selected bounds; original source names are unknown.

- `0x452bb30..0x452bb46`: writes a 40-byte output as five words `[0,0,8,0,0]`,
  returning the output pointer in RAX. `.rela.dyn` contains an R_X86_64_RELATIVE
  reference at `0x64fdb00` to this start. Its owning data structure is unresolved.
- `0x2bdd230..0x2bdd250`: reads two unaligned 16-byte chunks through RSI and
  writes them at RDI+8 and RDI+24, writes `0x8000000000000013` at RDI, and returns
  RDI in RAX. No relocation addend equals this start. Original tag meaning and
  type remain unknown; this is the holdout, not an attributed dependency.

A focused search for relative E8 call operands in `.text` finds none targeting
either start. This excludes neither indirect calls nor tail-jump references.
Replay checks that negative result and the exact relocation references.
No executable membership or unwind-table entry alone is treated as ownership.

## Paired experiment and negative result

`probe.rs` is independently authored from the explicit stores and loads. Its
names describe the experiment, not recovered source identities. Each build uses
rustc 1.95.0 (59807616e1fa2540724bfbac14d7976d7e4a3860), LLVM 22.1.2,
`--crate-type lib --edition 2024 -C opt-level=3 -C codegen-units=1
-C panic=unwind --emit=obj`, changing only `-C force-frame-pointers=no/yes`.
No Cargo graph, registry, public networking, target execution, or linker-byte
transplantation is involved. These are object-code experiments, not linked-node
builds or evidence of the historical LTO/CGU settings.

| Candidate | Target size | FP=no | FP=yes |
| --- | ---: | --- | --- |
| empty_words | 22 | 22 bytes, full raw equality | 27 bytes, unequal |
| tagged_payload holdout | 32 | 32 bytes, unequal ordering | 37 bytes, unequal |

Forced frame pointers add `push rbp; mov rbp,rsp` and `pop rbp` to both
candidates. The positive constructor discriminates these two settings for this
source/toolchain. The holdout preserves the absence of those instructions but
**does not reproduce the complete target body**: rustc places its tag store
before the payload copies, while the target stores the tag last. No instructions
are reordered or masked in the comparison. The initial borrowed-array variant
and the final by-value variant produce identical holdout bytes; replay retains
this failed ABI alternative. The holdout therefore cannot independently confirm
the chosen source/ABI or establish a global frame-pointer setting.

`results.json` retains raw object disassembly, full candidate bytes/hashes,
compiler version, comparisons, and independent test output. All candidate code
sections have no relocations. Caller, data-owner, original type/layout, object
language, Rust ABI uniqueness and whole-ELF closure remain unresolved. In
particular, tiny constructor byte equality is not unique source attribution.

## Replay and controls

From repository root:

```sh
python3 research/work-items/RE-001-i11391-w13n46-leaf-frame/replay.py
```

No arguments are required. Dependencies are Python 3, pyelftools, GNU objdump
(2.42 used), and installed rustc 1.95.0. Replay finds the target under an ancestor
repository root, verifies its full digest, maps the frozen ranges independently
with pyelftools, checks original FDE/CIE bytes and endpoints, builds paired
objects and rejects any function relocation. Transient outputs live in a
self-cleaning directory inside this packet. Only freshly built independent test
binaries execute; captured artifacts are only read.

Positive control is the unmasked, equal-length constructor comparison. Negative
controls reject truncation, extension, changed entry opcode and changed RET for
both ranges. An independently recompiled 8-to-9 constant mutation must also
fail the positive comparison. Both frame settings run two Rust tests checking
40-byte layout, payload offset 8, the exact constructor words, five boundary
byte patterns, and 96 isolated payload-byte patterns. These tests check candidate
semantics and boundaries, not captured-node behavior, invalid-pointer contracts,
or differential target execution. Replay verifies this packet's manifest when
present. No normalizations, disabled controls or borrowed code are used.

Two isolated absolute-root copies containing only this packet and the required
target artifact also run the no-argument replay. `isolation.json` retains their
comparison results; compiler output bytes must agree at both paths. No historical
Git objects, machine-specific Cargo paths or mutable registry hashes are needed.

## Validation and limits

Initial `make doctor verify` passed. `make reproduce` passed. The optional
`make catalogue-check` failed on stale `research/catalogue/byte-coverage.json`;
raw output is retained in `repository-checks.log`. This packet edits no registry
or catalogue, and the stale shared output is left untouched. Full unsharded
`make test` was not run, as assigned. Final manifest verification and whitespace
checks are recorded in `validation.md`.

This is a bounded positive recovery plus a negative holdout, not resolution of
all #11391/#3929 acceptance criteria. The next useful question is attribution of
the constructor's relocation owner and a source/ABI explanation for the holdout's
store ordering. Node-wide frame-pointer policy remains unresolved.
