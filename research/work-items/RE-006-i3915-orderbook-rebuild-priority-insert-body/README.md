# RE-006 #3915: complete priority-index insertion candidate

Component: orderbook. Target: Linux x86-64 hl-node #115, full SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source revision and tool versions: `validation.json`. New source is MIT.

This packet supplies an independently authored complete Rust candidate for
`0x4dbe910..0x4dbedcf`, the priority-index insertion callee of the queue-splicing
owners. The compiler emits **1,231 bytes against the target's 1,215 bytes**;
two builds are identical. This is an extent mismatch, with no byte-identity,
normalization, helper-closure, whole-module or gate credit.

## Scope and overlap

The priority-range packet listed this insertion callee as unidentified. The
priority-level packet identified its caller and logical insertion role, and
book-insert-ring stubbed the call. Their earlier observations are context, not
new credit. The prior worker's priority-range-body result is excluded even
though absent from this snapshot. The new deliverable is this callee's complete
compiled candidate, explicit representation-transition tests and unmasked
comparison, not another range recovery or queue-splice audit.

The selected byte-window overlap query found no registered interval intersecting
this FDE. `target.json` pins that focused result, the empty seed result, actual
FDE, all direct branch destinations and calls. Shared registries, existing
source, evidence and gates are unchanged. The insertion is a generic map
specialization owned here through orderbook caller evidence; no claim that the
underlying container algorithm is unique to orderbook.

## Observations and inferred source

Addresses are linked ELF VAs, ends exclusive. `capture.py` reads the authentic
`.eh_frame` FDE and decodes the entire body; every direct branch lands on an
instruction start within it. `target.hex` is compact original evidence, never
linked or executed. Caller instructions at `0x5911a67` and `0x5911d07` both
call this exact entry. The callers are the previously established priority
queue insertion twins; only these local edges are newly pinned here.

* `0x4dbe93d..0x4dbe959`: map word 0 is tested for the signed-minimum niche;
  tree length at +0x18 is compared unsigned against 32. A smaller tree is
  collected into a ring **before searching**, including on a replacement.
* `0x4dbeab0`: ring search; nonzero RAX denotes a miss. The conjunction with
  length >=64 at `0x4dbeabf..0x4dbeaca` controls promotion. A hit at 64 or more
  entries does not promote. A 31-entry tree demotes even on a hit; 32 stays tree.
* `0x4dbebce..0x4dbec05`: a hit checks the logical index, adds ring head,
  subtracts capacity once if necessary, selects a 24-byte row and exchanges its
  +16 value. It returns tag 1 and the old value; the key is untouched.
* `0x4dbecb2..0x4dbecbb`: tree comparison uses priority at key +8 in descending
  unsigned order, then OID at +0 in ascending unsigned order. Keys are 16 bytes;
  values are usize. The source `Key` field order derives this lexicographic
  order with `Reverse<u32>`; Rust places OID first in memory.
* `0x4dbeb9f` inserts a missing ring row; `0x4dbed1f` inserts through a tree
  vacant entry. Successful new entries return tag 0. The target retains checked
  access failures and two unwind cleanup continuations.

`candidate.rs` reconstructs entry dispatch and occupied/vacant operations using
safe Rust and standard-library storage. This is source inferred from the
instructions, not recovered proprietary source. It assumes valid sorted,
unique-key collections and ordinary returning library operations. The tests
compare logical output with BTreeMap and independently assert the observed
representation policy; they do not execute or emulate the target.

## Raw comparison and calls

`candidate.hex` and `comparison.json` preserve the entire compiler-produced
symbol, its hash and all 13 object relocations. No truncation, padding, byte
placement, operand masks or normalized-equality claims are used. Relocation
kinds are ELF x86-64 PLT32 (4), PC32 (2), and GOTPCREL (9), all addend -4.
`target.json` records the original call instructions and resolves indirect
slots through actual R_X86_64_RELATIVE records. Compiler data relocations point
to its own panic string/location; target data and panic location identity are
not closed. Target has separate checked-access failure blocks; the candidate
shares one. Target stack allocation is 0xd8, candidate 0xf8.

The six structural call-role hypotheses are checked against complete target
FDE hashes in `helpers.json` and compiler symbols, independently of the main
body. Raw output is in `checks.log`:

| Target | Role inferred from compiled callee | Target / candidate bytes | Raw equal |
|---|---|---:|---|
| 0x5ba3a60 | tree iterator collection into Vec | 641 / 657 | no |
| 0x51da3a0 | tree iterator draining | 938 / 996 | no |
| 0x57fa600 | ring binary search | 467 / 494 | no |
| 0x5167840 | ring collection into tree | 413 / 430 | no |
| 0x57ef760 | ring insert_mut | 253 / 253 | no |
| 0x51edf20 | tree vacant-entry insert | 290 / 237 | no |

These are hypotheses supported by call position and compiler symbols, not
resolved symbol identities. Even the equal-sized insert helper has different
raw bytes; no relocation qualification is claimed. Allocator, panic and unwind
callees remain external. There is no transitive call closure.

## Replay and controls

From repository root, no required arguments:

```sh
python3 research/work-items/RE-006-i3915-orderbook-rebuild-priority-insert-body/replay.py
```

Requires installed rustc 1.95.0, Python, Capstone and pyelftools. Builds are
serial (one job); all temporary output goes under the current root's `work/`.
No downloads, Cargo dependency resolution or captured execution occurs.
The replay verifies MANIFEST, recompiles twice, checks exact candidate and
relocation records, compares all six helper hashes, runs debug and optimized
Rust tests, then compiles five semantic mutations and requires failure.
With the target present it also authenticates the full artifact and rechecks
every retained main/helper body hash. In an isolated copy without artifacts it
uses explicitly frozen evidence; this mode does not re-establish original ELF
provenance. `capture.py` and `capture_helpers.py` retain the exact original static
extraction procedures and actual FDE validation, for use with the artifact.

Two Rust tests per profile cover lengths 0/1/2/30/31/32/33/63/64/65/128,
small/tree and hit/miss cases; all generated ring head positions at lengths
1..64; replacement old values and row preservation; OIDs 0/u64::MAX and priority
0/u32::MAX. Mutations rejected: demote <=32, promote >64, promote on hit,
incorrect replacement return, reversed ring comparator. Twelve independent
instruction corruptions fail the structural checker with the full-body digest
check deliberately omitted for that control. This establishes that the local
checker observes those instructions, not behavioral equivalence of the target.

`make doctor verify` passed. No inventory/literal interpretation changed, so
`make reproduce` is not applicable. Final `make verify`, `git diff --check` and
two isolated absolute-path replays are recorded in `final-checks.log`. Full
suite and catalogue validation remain the coordinator's responsibility.

## Remaining gaps

No gate changes. Rust logical transition tests and whole-body compiler evidence
are supplied; raw ABI identity, helper implementations, allocator behavior,
unwind tables, target panic locations and corrupt native-pointer behavior are
unproven. The unsafe target representation is not accepted as a Rust input.
Next bounded question: determine why ring binary search is 494 versus 467 bytes
and whether its generated comparison/control flow accounts for the caller's
remaining code-generation differences. This packet does not claim that fixing
that helper alone will make the main insertion body identical.
