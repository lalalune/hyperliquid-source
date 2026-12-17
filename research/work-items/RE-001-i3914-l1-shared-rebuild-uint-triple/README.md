# RE-001 #3914: complete event Uint-triple adapter compiler comparison

Component: l1-shared. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base snapshot: `2e068446739e6ef1ffb577b2d4774b5cbfa41ed2`.
Independently authored MIT Rust; existing vendored dependencies retain their licenses.
No node/visor execution, emulation, networking, signing or gate change.

## New result and scope

The previous event-context and ABI-flatten packets established the semantics of
`0x44e6af0` but did not compile its complete adapter. The focused catalogue/seed
snapshot in `focused-records.json` records no overlapping registered comparison.
The prior ABI-flatten packet explicitly names this adapter as its next question.
Existing source files are manifest-pinned; this candidate is entirely inside a
new packet and changes none of them or their dependency graphs.

The complete **324-byte FDE `0x44e6af0..0x44e6c34`** is now independently compiled:
**280/280 non-relocation bytes match**, including its cleanup paths, with eleven
actual four-byte compiler relocations covering the other 44 bytes. Zero complete
raw-equal bodies; one relocation-qualified adapter; no closed call chain or
whole-component denominator. No registry/coverage increment is made here.

`candidate.rs` constructs three tag-4 tokens from input u64s and calls an
out-of-line encoder, then drops the allocated token vector. The supplied encoder
implements only unsigned 256-bit word materialization. It deliberately rejects
other variants. Its implementation is not claimed equivalent to the generic
native encoder. The enum's other payload variants provide a layout/drop context;
this packet does not independently establish their native semantics. Matching
adapter bytes corroborate this layout context only for the observed Uint path.

## Original observations and call boundaries

All addresses are linked ELF VAs. Replay authenticates the full artifact, reads
actual `.eh_frame` FDEs, completely decodes the adapter, checks local jump targets
against decoded instruction boundaries, and decodes the caller FDE
`0x421dc00..0x421e171` to locate direct call `0x421dd15`. Original adapter bytes,
CFG edges, FDE record address, caller hash and every call operand are in
`records.json`; `observations.asm` contains only this bounded complete adapter.

Observed allocation size is 120; token stride is 40; tags are 4 at offsets
0/40/80. Inputs at offsets 0/8/16 become the low limbs, with the other three
limbs zero. The encoder receives count 3. This construction was already known;
the compiler proof of its complete native body is new.

| Compiler operand offsets | Target destination | Remaining qualification |
| --- | --- | --- |
| 26 | slot `0x64df480` → `0x6355830` | `_rjem_malloc`, body not compared |
| 151 | slot `0x64e0140` → `0x169e350` | limited Uint encoder versus full generic encoder |
| 190, 285 | `0x3d8fae0` | Token drop helper, body not compared |
| 211, 306 | slot `0x64df4a0` → `0x635de30` | `_rjem_sdallocx`, body not compared |
| 244 | slot `0x64df490` → `0x141e251` | allocation error helper |
| 257 | `0x44e3500` | vector cleanup helper, body not compared |
| 265, 320 | slot `0x64df4c0` → `0x1680cab` | panic-in-cleanup helper |
| 314 | `0x63f0a50` | `_Unwind_Resume` PLT, loaded import not closed |

Each call is associated with its actual relocation field, not an arbitrary
normalization mask. Local calls use R_X86_64_PLT32; indirect calls use
R_X86_64_GOTPCREL; addends are -4. Section-symbol names identify local drop glue.
No instruction, immediate, branch, padding, offset or extent is normalized.
Unwind-table/LSDA equality is not measured. Business meaning of context inputs,
allocation failures, generic token behavior and downstream event use stay open.

## Replay and dependencies

From repository root, no required arguments:

```sh
python3 research/work-items/RE-001-i3914-l1-shared-rebuild-uint-triple/replay.py
python3 research/work-items/RE-001-i3914-l1-shared-rebuild-uint-triple/portability.py
```

Replay writes only under `work/`; `UINT_TRIPLE_BUILD` optionally selects output.
The portability check copies only this packet, its pinned dependencies, two
static ELF parsers and the authenticated artifact into two fresh absolute roots,
then rebuilds and checks from each root. No historical Git objects are needed.
`--record` is the explicit evidence-authoring mode; default replay never rewrites
records. `MANIFEST.sha256` uses repository-root-relative paths. Dependencies are
pinned separately by precise vendored file hashes, not a changing registry hash.

Build: Linux x86-64, rustc 1.95.0 (`59807616e`, LLVM 22.1.2), edition 2021,
opt-level 3, ThinLTO, overflow checks, default release codegen-unit setting,
`-C save-temps`; Cargo offline/locked, at most two jobs. Python 3.12, Capstone
5.0.7 and pyelftools inspect static inputs. No original compiler flags or original
Rust syntax are claimed recovered.

Four tests in both debug and optimized standalone builds check 1,331 unsigned
boundary triples, 192 one-bit/lane positions, output order, 40-byte/8-aligned
layout with tag/low-limb offsets, and rejection of an unsupported token.
Eight evidence corruption controls reject changes to compiler bytes/hash/extent/
relocations, target digest/end/calls, and wrong local callee name. Four semantic mutants compile first,
then fail tests: wrong input lane, wrong limb, reversed limb order and little
endian payload. These are authored-code tests and static evidence, not target
execution results.

## Retained negatives

`system-allocator-mismatch.json` preserves the initial 317-byte candidate and
relocations; it used direct rustc rlib compilation and a ThinLTO driver with the
standard allocator, rather than this Cargo allocator context. The second
candidate (`array-initializer.rs`, `array-initializer-mismatch.json`) has the same
324-byte extent but 66 differing non-relocation bytes. Its direct literal arrays
schedule initialization differently. The successful candidate uses a zero-filled
limb array followed by setting limb zero; both express the established semantics.
These failures are neither padded nor truncated nor counted as matches. Their
source variant and output are retained; default replay rebuilds the final candidate.

Next: compare the two generated drop helpers and close the limited encoder's
boundary against the full native encoder before asserting helper-chain identity.

Absolute-path replay initially rejected identical compiler bytes because Cargo
changed the trailing 16-hex Rust disambiguator on the three local symbol names.
Replay preserves raw symbols in each build's `replay-records.json`, and compares
only those trailing local hash suffixes canonically. Names, relocation offsets,
addends, types, target calls and all code bytes remain checked. A wrong-callee-name
control ensures this does not erase function identity. This is symbol metadata
normalization, in addition to the explicitly listed code relocation operands.
The initial isolated-copy permissions error is retained in
`portability-negative.txt`; the harness preserves executable modes now.
