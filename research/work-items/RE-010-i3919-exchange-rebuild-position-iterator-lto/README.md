# RE-010 #3919: funding position-store to iterator construction

Component: exchange / Rust alloc dependency. Linux x86-64 hl-node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source checkout `f7c2a2df3a2444167394226321cbc1b494a39eae`; overlap checked against
origin/main `432bf79d6` after an initial fetch of `42a0081a4`.

This packet recovers the **typed ownership boundary from the native 32-byte
position store to the 72-byte iterator consumed by funding settlement**.
`construction.rs` is a new independently authored constructor, using the prior
MIT `positions.rs` iterator. Its complete compiler body is 191 bytes with no
calls or relocations. The target constructor is inlined inside settlement;
**no standalone target FDE or constructor byte identity is claimed**.

## Distinct question and overlap

The initial candidate was the iterator's documented 604/588-byte mismatch.
A shard search on latest main found the existing
`RE-001-i3906-foundation-l1map-iter-wave1` registration for `0x45050e0`.
That comparison is not new coverage. The retained independent ThinLTO replay
is supporting evidence only: it produces the same 588-byte extent and checks
all four relocation bindings, without placement or transplanting bytes.

The substantive new question is the construction boundary: prior exchange
position-tree, compact-position and iterator-panic packets had not supplied a
typed native-store constructor or checked the active enum payload against the
settlement initialization. Those prior discoveries and source are credited and
unchanged. The #115 seed catalogue is empty. No production source, prior packet,
registry, generated file or gate changes are included.

## Original observations and reconstruction

All coordinates are original ELF VAs, exclusive ends. Selected instructions are
inside the exact settlement FDE `0x4205370..0x4205dde`, not inferred function
boundaries. Target `.text` file offsets here equal VA minus `0x1000`.
`construction.tsv` retains the initialization `0x42053a4..0x4205489` and the
complete new compiler constructor. `construction_check.py` checks 42 target and
26 compiler facts. The field contract follows their loads, branches and stores;
this is static dataflow inspection, not captured-instruction execution.

- Store word zero is capacity for compact storage, or `0x8000000000000000`
  for tree storage. The target tests signed-negation overflow; the typed Rust
  enum compiles to the same test. Compact words 1..3 are buffer/head/length;
  tree words 1..3 are root/height/length when a root exists.
- Compact construction uses a 72-byte row. For nonempty storage, let `h` be
  head folded once at capacity, `first = min(length, capacity - h)` and
  `second = length - first`. Iterator words 0..4 are
  `[2, buffer+72*h, buffer+72*(h+first), buffer, buffer+72*second]`.
  Empty storage uses zero offsets even when capacity is zero. These are the
  two physical slice cursor/end pairs used by the iterator.
- Tree construction sets `present = (root != 0)`. Active words are
  `[present, 0, root, height, present, 0, root, height, length]`.
  Without a root, presence/root/count are zero; the absent Option's height
  words 3 and 7 are unspecified and never inspected by the owned controls.
- The target stores the iterator at stack +0x70 and passes exactly that address
  to `0x45050e0` at call site `0x42054ff`. Its compact path also writes inactive
  words 5..8; the Rust constructor leaves them unspecified. **Whole-object
  byte equality would be an invalid requirement.** Only the initialized active
  fields are compared. Native nominal type names remain inferred.

`check.rs` constructs actual owned stores, reads only the compiler-established
initialized words, checks them against those target-derived formulas, then
consumes the returned iterator and checks mutations. The test-only pointer reads
are confined to owned Rust objects; no native pointers or captured code run.
The constructor itself uses safe Rust collection APIs.

## Supporting compiler comparison

`comparison.json` and `observations.tsv` retain the complete iterator FDE,
CFG edges, compiler relocation records, hashes and linked dependencies. Two
ThinLTO builds give the same 588-byte iterator body. The direct object baseline
still gives 604 bytes. Of the 588 bytes, 572 agree unchanged; four four-byte
operands at offsets 561, 567, 576 and 582 differ. Raw linked equality is false.
The object has two R_X86_64_PC32 and two R_X86_64_GOTPCREL relocations, addend -4.
Those are the only masks. `compiler.hex` is the unmodified compiler section.

The location records at `0x648f338` and `0x648f350` resolve to matching paths,
lengths, lines and columns on both sides. Both target calls use GOT `0x64df830`
resolving to `core::option::unwrap_failed` at `0x1680c10`. Its invariant bytes,
43-byte message and next panic edge `0x1680e60` are checked against the linked
Rust helper. No dynamic relocation lies inside the iterator's target body.
This confirms the existing dependency, without requesting duplicate coverage.

## Replay, controls and verification

From repository root, offline on the assigned Linux box:

```sh
python3 research/work-items/RE-010-i3919-exchange-rebuild-position-iterator-lto/replay.py
make doctor verify > work/worker20-final-doctor-verify.log 2>&1
```

Replay writes only ignored work outputs, and compares the retained artifacts.
It never executes or emulates captured instructions. Requirements are installed
rustc 1.95.0, Python capstone and pyelftools. Exact flags are in replay: edition
2021, `-O`, iterator library `-Cembed-bitcode=yes -Ccodegen-units=16`, consumer
`-Clto=thin -Csave-temps`. Constructors are also compiled directly with
`--crate-type=lib --emit=obj`. Compiler commands run sequentially. New code is
MIT; std/alloc/core retain MIT OR Apache-2.0. No external downloads or fabricated
Cargo graph are needed.

Both builds pass active-field and traversal checks for 8,320 deque shapes,
including 2,016 physically wrapped cases, an additional zero-capacity deque,
and 36 real trees with three insertion orders and sizes up to 4,096. Controls
cover unsigned keys across 2^63 through u64::MAX, reference mutation, and three
calls after exhaustion. Three constructor corruptions (tag, tree count input,
back-root output) and five dependency/caller corruptions are rejected with the
outer digest check bypassed. Full original digest validation runs first.

Initial harness failures were corrected: a deque fixture grew rather than
wrapped; the constructor's export attribute conflicted with `forbid(unsafe_code)`;
and rustc needed the explicit dependency search path for the two-library test.
None was bypassed. Final replay output is retained in `offline.log`. Both the
initial and final `make doctor verify` are run with verbose logs under work.
No inventory/literal analysis changes require `make reproduce`. Full suite and
catalogue checks remain coordinator-owned.

## Limits and next question

The constructor contract covers valid owned compact/tree stores and initialized
fields only, not arbitrary malformed native memory. The 191-byte constructor
has no target standalone FDE; the whole settlement body remains unmatched.
Original nominal types, allocation history, unwinding, allocator/error behavior,
outer settlement and whole-ELF identity remain open. The supporting iterator
comparison adds no new registered bytes. No gate is requested. Next recover the
settlement result aggregate's layout through its serial caller, including its
empty-result discriminant and ownership transfer.
