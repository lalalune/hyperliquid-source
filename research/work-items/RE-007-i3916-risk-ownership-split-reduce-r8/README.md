# RE-007 #3916: complete split/reduce dependency contract at 0x29f9d30

Component: risk. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline: `120f09890`. Independently authored MIT Rust, static binary observations,
and explicitly abstracted dependency interfaces. No scheduler identity claim or gate change.

## Scope and overlap

The lowest unresolved caller in worker 23's prior ownership chain is join
`0x2951bf0`; its two direct edges at `0x2951da8` and `0x2951f82` select
`0x29f9d30`. Latest main already has complete source-body matches for its cleanup
callees `0x29ea530` and `0x2e4bc60`, and a registered candidate for callback
`0x2a153d0`. Those are excluded. The selected helper still has the original
565/808-byte extent mismatch. Its initial Rust candidate delegates splitting and
reduction to Rayon; prior worker packets prove closure wiring and fold unwind,
not the complete split-budget/reduction contract implemented here.

All worker-23 retained branches and `git log --all` were checked; no pending
packet overlaps these new files. The seed catalogue has no inferred address seeds.
This packet supplies a complete independent helper body with explicit external
interfaces and tests of the newly established rules. It does not replace the
original candidate or claim that the previous implementation was incorrect.

## Observed contract

Coordinates are original ELF VAs. Actual FDE: `[0x29f9d30,0x29fa058)`, 808 bytes,
192 completely decoded instructions. Replay validates every direct branch target
against decoded boundaries and retains their addresses in `comparison.json`.
`observations.tsv` includes original bytes for 67 new contract assertions; the
prior worker-dispatch checker supplies the four complete closure constructions.
The checked caller edges originate inside the actual 1618-byte join FDE.

* Compute `half = total >> 1`. If `half < min`, fold immediately, before any
  stolen-state, budget or registry lookup. A zero stolen byte plus zero budget
  also folds. The fold starts with `(capacity,pointer,length)=(0,8,0)`, carries
  the capture, and receives the **slice length**, independently of `total`.
  Calls are `0x24e5d00` then `0x229ba90`.
* Without stealing, halve the nonzero budget. Any nonzero stolen byte instead
  chooses `max(old_budget >> 1, registry[0x208])`. The first registry comes from
  `*worker_slot(0)`, worker `+0x110`, or the global-registry pointer if null.
  `cmovbe` at `0x29f9df5` is an unsigned maximum, including equality.
* Only after that lookup does `ids_len - half` check borrow. Underflow calls
  through GOT `0x64df6b8 -> 0x1680e80`; the Rust interface names this terminal
  dependency `bad_split`. Its exact diagnostic payload is not reproduced.
* Dispatch uses the separate TLS worker lookup, repeating it after global
  initialization when initially null. Existing worker/same-registry routes call
  join with flag zero; null goes cold, and a different registry goes cross.
  The closure carries total, half, updated budget, both slice extents and captures.
  Both left-total and left-length use **half**, not original total.
* The join returns two 24-byte lists. If the left tail is nonnull and right head
  nonnull, link left-tail `+24` to right head and right-head `+32` back to left
  tail; add lengths with wrapping machine arithmetic. Null right head preserves
  left. Null left tail selects right and still destroys any retained left head.
* That retained-head loop reads next at `+24`, clears the next backlink at `+32`,
  skips vector freeing for zero capacity, otherwise frees `capacity*24` bytes
  modulo 2^64. It always frees the 40-byte node. Flags are zero. Both call sites
  use the allocator loaded from `0x64df4a0 -> 0x635de30`.

Names such as list, worker, registry and budget are layout/role inferences.
The budget rule independently agrees with the licensed vendored Rayon 1.10.0
`src/iter/plumbing/mod.rs` Splitter/LengthSplitter implementations; this is not
version identification. No unlicensed inferred source is copied.

## Implementation and comparison

`helper.rs` implements the entire described body. All dependencies are declared
external and unresolved in the comparison object; tests supply instrumented
implementations solely to observe argument/state transitions. No target address
is called. `read_worker_tls` abstracts the actual `fs:-0x488` reads, and
`bad_split` abstracts the terminal panic. They are intentional ABI gaps.

Fresh Rust 1.95.0 objects from two distinct directories produce identical complete
648-byte `mark_split_reduce` bodies and relocation records. Target is 808 bytes:
**extent mismatch, not identity**. No padding, transplantation, normalization,
aligned-byte credit, or replacement of the earlier candidate. Register allocation,
TLS access, panic arguments, direct versus indirect calls and branch layout
remain different. All object relocations are retained in `comparison.json`;
no dependency stub is counted as reconstructed code. No Cargo graph/dependencies
are introduced: the packet compiles directly with pinned rustc and its sysroot.

Six tests cover leaf priority, zero/nonzero budget, noncanonical nonzero stolen
bytes, reset below/above half-budget, all four dispatch routes, unequal total and
slice length, exact split boundary, subtraction rejection before dispatch,
empty/nonempty list combinations, bidirectional links, wrapping length/capacity,
zero capacity, retained-head cleanup and ABI layout. Tests execute only this
new Rust. Inconsistent list head/tail and extreme lengths are machine-level
boundary controls with valid fixture storage, not claims of reachable Rayon state.
External functions must obey their described output/layout and no-escape contract;
thread scheduling, race freedom and unsafe-pointer validity are not established.

## Reproduce and verification

From repository root, no arguments and no tracked-file writes:

```sh
python3 research/work-items/RE-007-i3916-risk-ownership-split-reduce-r8/replay.py
sha256sum -c research/work-items/RE-007-i3916-risk-ownership-split-reduce-r8/MANIFEST.sha256
```

Replay authenticates the artifact, FDE, CFG, caller edges, GOT RELATIVE relocations
and contract assertions; rebuilds twice in different temporary paths under
ignored `work/`; runs six Rust tests; and compares observations to committed JSON.
Eight instruction mutations and two false FDE boundaries are rejected. Three
source mutations (maximum to minimum, saturation instead of wrapping, wrong link
field) compile but fail the focused tests with exit 101. These failures are
expected controls, retained in the comparison report. `--write` is an explicit
maintainer mode that regenerates this packet's two observation files only.

Tools: Python 3.12.3, Capstone 5.0.7, pyelftools 0.33, GNU objdump 2.42 (initial
inspection), rustc 1.95.0 `(59807616e 2026-04-14)`. Compile options are edition 2021,
`--crate-type=lib --emit=obj -C opt-level=3 -C overflow-checks=yes -C panic=unwind`.
Builds are sequential (one job); tests use one thread. Reader hashes are recorded.

`make doctor verify` passed; verbose log is `work/round8-23/doctor-verify.log`.
It verified 39 imported files/pins and 10061 manifests / 72968 entries, reporting
2651 grandfathered rows without committed files. Analysis is ready; exact rebuild
is not ready. Initial replay correctly failed an incorrect expected panic GOT
addend (`0x1680b70`); reading the actual relocation established `0x1680e80` and
the corrected check passes. No failed check is treated as passing.
No inventory/literal interpretation occurred; `make reproduce` was not needed.
Full suite/catalogue remain coordinator-owned. `offline.log` retains final replay.

Remaining: concrete TLS and panic ABI integration, dependency implementations,
source/target unwind equivalence, scheduler concurrency, and the full join body.
Next useful comparison is the complete join `0x2951bf0`, now with an explicit
independently testable split/reduce dependency contract. All original five
mark-collection extent mismatches remain open.

Final checks: `make -j2 verify` passed (10062 manifests / 72975 entries), as did
`python3 research/work-items/RE-007-i3916-risk-ownership-worker-dispatch/check.py`
(seven FDEs, twelve direct edges, two callback edges, four closure constructions,
four copies, nine controls), packet SHA-256 verification and `git diff --check`.
The pre-commit fetch succeeded at `de52b99cd975910164b7597d1e4d1a78dbbd45f7`.
Incoming #3916 changes concern margin-table/tier serialization; the selected helper
and both imported analysis readers are unchanged. No rebase, merge or push occurred.
