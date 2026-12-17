# RE-001 #3929 worker 27: duplicate-question predicate and real BOM blocker

Component: risk (question metadata). Target: Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `d5b5674f36e497e62eba497860bcba06577a1536`, the locally available
`refs/remotes/coordinator/w14`. Static inspection only; no target execution,
network access, source implementation, registry edits or acceptance-gate changes.

## Blocker and disposition

`regression-before.txt` preserves the requested focused regression: 4 tests run,
1 error. The live BOM rejects three genuinely unowned, tracked source directories:
`src/node115-risk-question-sets`, `src/node115-risk-spot-price-route`, and
`src/node115-risk-spot-prune`. The first is a Cargo crate; the latter two contain
bare Rust source. `ownership-gap.json` records the exact focused tracked file
hashes and empty ownership sets. These are not ignored build leftovers.
The test and audit correctly detect a current ownership gap. No test fix is
justified within this assignment: allowing these paths would weaken closure,
and changing the shared component registry is explicitly out of scope.
The original test and all its controls remain untouched. Its passing negative
control test is not proof that each individual corruption was detected: the
already-invalid live BOM can cause early rejection before the injected defect.
No attempt is made here to hide that limitation or modify pinned audit evidence.

The authorized fallback is new function recovery in the affected component.
The anonymous risk inventory row at `0x3c098e0` had no registered byte window.
The earlier settled-outcome-history-text packet records its iterator call site
as context, not this function's duplicate predicate. The present recovery does
not claim discovery of that previously recorded xref. Existing question-entry
source is currently owned by risk; replay checks that focused ownership and
checks every live byte-window shard for primary-function overlap.

## New static recovery

All coordinates are ELF VAs, with exclusive ends. The primary actual .eh_frame
FDE covers `[0x3c098e0,0x3c09aed)` (525 bytes), FDE file offset `0x12430b4`.
The primary file window is `[0x3c088e0,0x3c08aed)`. No normalization masks.
`records.json` contains complete instructions, body hashes and decoded FDE
records for the primary, two key-collection helpers and three callers. The
helper/caller bodies are context, not six newly reconstructed functions.

Observed behavior:

- RDI is an output pointer; RSI supplies a map-like object; RDX supplies two
  string-like triples. Candidate pointers/lengths are read at RDX+8/+16 and
  RDX+32/+40. Capacity fields do not participate in equality.
- Map data/count are RSI+0xe0/+0xe8, with 120-byte rows and a qword key at
  row+0x70. At `0x3c09935`, `0x451ef20` receives the full row range.
  Its child `0x3dc21d0` reads row+0x70 and advances by 0x78 while collecting
  qwords. The parent sorts small collections with unsigned comparisons,
  dispatches lengths >=21 through slot `0x64e92e8`, and calls `0x39004d0`.
  Tree construction and the large-sort algorithm remain opaque boundaries.
- `0x37c4aa0` yields key pointers. Null ends traversal. Zero count skips;
  singleton compares row+0x70 directly; multiple rows use `0x47172c0` and
  `0x3ed2b10`, with failed lookup returning to iteration. A returned index
  >= count takes the bounds path, not the duplicate path. The bounds source
  relocation resolves to the indexmap `map.rs` path at line 762, column 26.
- For the selected row, +0x10 must equal the first candidate length, then
  `bcmp(row+8 pointer, candidate+8 pointer, length)` must return zero.
  Next +0x28 must equal the second length, then the second `bcmp` must
  return zero. ELF GLOB_DAT slot `0x64df9f8` names `bcmp`, independently of
  a guessed function name. Every unequal length or comparison resumes the loop.
- Only after both equalities, `0x3c09a75` writes output word `0x0191`,
  output+8 points to literal VA `0x7bb37a`, and output+16 is 18:
  the exact bytes are `duplicate question`. Exhaustion writes `0x01a2`.
  Both paths drop the temporary collection via `0x392f8e0`. The cleanup
  landing pad also calls that drop helper, then `_Unwind_Resume`; a further
  indirect cleanup-panic edge is retained in the full body.
- RELATIVE slot `0x64e7e38` resolves to this function. Complete caller-body
  decoding establishes calls at `0x2c5ff4b`, `0x55dbb22`, `0x55dc782`.
  The first compares the returned word against `0x01a2` immediately afterward.

Inference: this is a duplicate-question metadata guard, comparing two textual
fields (plausibly name and description). The diagnostic supports question
attribution; exact original Rust names and the broader error enum are unknown.
The predicate is conjunction, not a name-only uniqueness rule: equal first
strings with unequal second strings continue searching. Empty byte strings
can compare equal on both fields under the normal valid-string contract.
No language normalization, case folding or numeric conversion appears in
this body. No behavior is claimed for invalid pointers or malformed trees.

## Replay and validation

Run from repository root:

```sh
python3 -B research/work-items/RE-001-i3929-w14n27-question-duplicate/replay.py
python3 -B tools/run_tests.py tests --only test_audit_i8595_source_license_bom_115.py
make verify
```

The second command is expected to continue reporting the real ownership gap
on this base; it is not converted into an expected-failure test. `validation.txt`
retains actual final command outcomes. `doctor-verify.txt` retains initial
analysis readiness and authenticated-input/packet verification. Full regression
is reserved to the coordinator and was not duplicated.

Tools: Python 3.12.3, pyelftools 0.33, Capstone 5.0.7, GNU objdump 2.42.
Disassembly exports use `objdump -dw -Mintel --start-address=START
--stop-address=END artifacts/node/115/hl-node` over the three exact ranges
listed in replay's first three RANGES. Replay parses actual EH CFI directly;
pre-existing ignored work/index records were search leads only. It does not
require Git history, ignored work files, external services or absolute paths.

Replay authenticates the full target, complete FDEs and instruction spans,
literal, relocation identity, three caller instruction boundaries, focused
current ownership and current non-overlap. Independent semantic obligations
reject mutations to each comparison's continue edge, the bounds branch,
diagnostic, relocation and caller slot; extent corruption and a one-bit change
at every one of the 525 primary-body byte positions are also rejected.
These are static evidence controls, not dynamic equivalence tests.

## Limits and next step

One new primary function's bounded semantics recovered; zero compiled Rust
comparisons and zero new accepted gates. No source or gate is modified.
Collection construction, hash/lookup behavior, allocator/error helpers and
transitive data/relocation/whole-ELF identity remain incomplete. The full-scope
node acceptance requirements remain in force. Next recover the exact candidate
metadata type and independently reconstruct this guard with the established
helper ABI; separately assign the three unowned source directories through
review of their existing evidence, without exempting them from BOM closure.
