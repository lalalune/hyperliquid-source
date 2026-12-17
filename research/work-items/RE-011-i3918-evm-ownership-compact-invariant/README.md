# RE-011 #3918: storage compaction termination and lookup ownership

- Component: evm; worker 33; independently authored MIT packet.
- Target: Linux x86-64 hl-node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base: `17bf8f3df` (prior commits retained unchanged).
- Final fetched main: `432bf79d6e7fe10a6a022f9ce7d14f1ed4486f55`;
  focused address searches found only the prior storage reserve packet.
- Claim: static observations, conditional algorithmic proof, independently tested
  Rust model. No target execution, instruction emulation, code-byte comparison,
  whole-function identity or gate claim.

## Unresolved question and overlap

The preceding `ownership-rehash-key-probe` packet explicitly leaves complete
re-seat termination and EMPTY in earlier probe groups open. `ownership-slot-reserve`
proves 104-byte transfer preservation but not destination correctness. This
packet closes that **conditional in-place compaction invariant** for the storage
reserve FDE, with its actual selector and initialization, rather than attributing
warm-address-map evidence to a different row layout.

Inspected latest main with fetch, ls-tree, show and focused git grep. Main's
`RE-011-warm-table-growth-115` already covers allocation helper `0x3ed8040`, so
that was not chosen. It treats different 64/32-byte maps. The empty #115
seed-candidates catalogue supplies no function claims. No inventory/literal
analysis or shared file is changed. This packet depends on the prior two
ownership packets; replay invokes their static checks explicitly. They remain
separate claims, not duplicated implementations.

## Original evidence

Coordinates are ELF VAs mapped through file-backed sections. FDE
`0x3ee1680..0x3ee1cb6` is 1,590 bytes / 392 decoded instructions.
`observations.json` retains its digest, actual FDE record, all direct branch
edges (each lands on a decoded boundary), all calls, 30 pinned instructions and
the constant bytes. `selected-disassembly.txt` retains only relevant slices.
The entry caller's relocation `0x64e7028 -> 0x3ee1680` and its seed binding are
rechecked by the dependency proofs.

| Slice / original addresses | Observation |
| --- | --- |
| `0x3ee18ef..0x3ee1950` | Signed byte compare against zero, OR with 16 copies of `0x80` at `0x454f80`: full controls 0..127 become pending 128; high-bit controls become EMPTY 255. |
| `0x3ee1950..0x3ee196e`, `0x3ee1cac..0x3ee1cb6` | Mirror initialization calls relocation slot `0x64df568`, resolved as `memmove`: 16 bytes to ctrl+B for B>=16, B bytes to ctrl+16 for smaller tables. Callee implementation is not proved. |
| `0x3ee1b74..0x3ee1b7a` | `cmp sil,[ctrl+i]` with sil=0, then JNO: process only byte 128. It is not a general high-bit selector. All 256 byte subtraction overflow cases are checked. |
| `0x3ee19c3..0x3ee1a3e`, `0x3ee1b12..0x3ee1b67` | Probe first high-bit lane; compare relative groups; finalize old slot if same group, otherwise finalize destination and distinguish EMPTY from pending. |
| `0x3ee1b0d`, `0x3ee1b67..0x3ee1b91` | Swap returns to hashing at the same source index; completed rows advance the scanner. |
| `0x3ee1b96..0x3ee1bef` | Empty-destination move clears both source controls, preserves the row, then advances. |
| `0x3ee1bf4..0x3ee1c27` | Growth allowance becomes full capacity minus unchanged item count. |

There are no calls within the re-seat loop. Prior packets supply byte-labelled
copy/swap preservation, identical key/seed expressions, group coverage, h2,
mirrors and the same-group predicate. Default replay rechecks those dependencies.

## Conditional proof

Assume an allocated valid power-of-two table B>=4, unique keys, consistent item
count, stable key hashes/seeds, nonaliasing memory, and successful mirror-copy
semantics. The real compaction admission bound is at most half full capacity;
the reasoning below needs only fewer than B live rows. No pending slots exist
before initialization. After conversion, each live row has exactly one pending
slot and there are no finalized slots.

Let P be the number of pending controls and F the set of finalized indices.
A probe always terminates: at least the current pending source is special, and
the established triangular group order covers the table. Its first special
slot lies in a group preceded only by fully finalized groups.

Each iteration reduces P by exactly one:

1. Same relative group: finalize the source and keep its row.
2. EMPTY destination: finalize destination, transfer row, clear pending source.
3. Pending destination in a different group: finalize destination, swap whole
   rows, leave source pending and re-hash the displaced row at the same index.

No transition changes a finalized control or payload. A newly finalized row is
in the selected probe group (including the same-group keep case). Every earlier
probe group is already full and, because F only grows, stays full. Lookup checks
all candidates before EMPTY in its current group, so an empty lane in that group
cannot hide the row. A later move can clear only a pending source, never one of
those earlier full groups. This closes the previous earlier-EMPTY obligation.

Swaps create no pending index, retain row ownership one-for-one, and cannot swap
with the source itself in the different-group arm. Moves also conserve live
rows; stale source payload is unreachable after its control is cleared. The
scanner never leaves a pending source behind, and never creates one behind it.
Thus it finishes with P=0 after exactly the initial item count of finalizations;
all original rows remain discoverable. This is an induction on P, not a claim
that testing all possible tables was performed.

## Rust model, replay and controls

From repository root, no arguments or external services required:

```sh
python3 research/work-items/RE-011-i3918-evm-ownership-compact-invariant/replay.py
sha256sum -c research/work-items/RE-011-i3918-evm-ownership-compact-invariant/MANIFEST.sha256
```

Requires Python, pyelftools, Capstone and pinned rustc 1.95.0. Default replay
hashes the whole target, decodes/checks observations, runs both prior static
proofs, then compiles only `model.rs` with `rustc --edition=2024 -O` into a
removed temporary directory under ignored work/. It compares retained output
byte-for-byte. It does not write tracked files. `--record` is an explicit
maintainer-only regeneration mode. No Cargo dependencies or graph are invented.

The model uses opaque hashes and distinct row identities with 104-byte payloads.
It does not compute the hash or claim these synthetic hashes are actual key
outputs. It checks row-multiset equality, pending rank, monotonic finalized
indices, and successful lookup of every finalized row after **each** step.
Small B=4,8 are abstracted as one circular group: the real padding/fallback
may select another destination but every destination is the same relative
group, so this compaction path keeps the row. Physical mirrors and row memory
are covered by static dependencies, not represented by the Rust model.

Passed 4,470 tables / 56,150 finalizations: 13,805 keeps, 3,504 swaps, 38,841
moves. Cases include every zero/one/two-row placement with all low-hash residues
for B=4,8, plus 500 deterministic layouts each at B=16,32,64,128,256; empty and
half-capacity boundaries, clustered hashes, wraparound starts, and h2 extremes.
Arbitrary initial layouts deliberately test a broader condition than only
insertion-generated layouts. `model-results.txt` preserves exact witnesses.

Four negative variants are detected: absolute rather than relative group
comparison (lookup hidden), overwrite rather than swap (ownership lost), discard
the displaced source instead of retrying (rank), and fail to clear the moved
source (rank). The independent byte-selector control also rejects confusing OF
with the sign bit. Prior replays add 40 displacement and 25 key/seed controls.

`make -j2 doctor verify` passed; verbose log is under `work/worker33/`.
No inventory/literal interpretation changed, so reproduce is not applicable.
Full-suite/catalogue integration remains coordinator-owned. No Rust raw/normalized
machine-code equality or two-build reproducibility measured; no masks used.
The initial template lookup used the nonexistent `work-item.md` and stopped
before writing files; corrected to `research/templates/EVIDENCE.md`. This was
not a successful validation run. Subsequent model and static checks passed.

## Remaining gaps

No gate changes. This completes the conditional compaction invariant, not the
full reserve helper: allocation/growth failure paths, allocator and memmove
implementation closure, runtime seed initialization, physical bounds for all
allocations, and whole-function Rust/target equivalence remain open. Next close
the storage-specific growth result/error contract and its caller consumption,
reusing rather than reimplementing the existing shared allocation proof.
