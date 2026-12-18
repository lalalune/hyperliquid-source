# RE-001 #3929 worker 17: BookOrderKey name adapter, with retained wave2 blocker

Component: serialization / orderbook adapter. Target: Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base revision and tools are in tools.json. New Python analysis is independently
authored (MIT). No implementation source, existing evidence, test, registry or
full-scope gate was changed. No captured executable was run.

## Blocker and scope decision

The requested isolated regression still fails: 5 tests, 1 failure and 1 error.
regression-before.log preserves the complete output. The census rejects the
exact overlapping interval `0x23ccbc0..0x23ccd0e` in the p12 vote-action pretty-JSON
packet. Wave2 identifies BoleRateCurve; the sibling candidate names RateCurve.
The current canonical registered owner is `node115-fp-ser2-risk-23ccbc0` in a
registry shard. Its actual target body hashes to
`7e646471a7e29cd7d7c07a0505f22312d83b0d201b034fa9abd9f15147db592a`.
The sibling README says its records include candidates it does not register.
Thus candidate presence and canonical ownership differ, but the original
census explicitly forbids overlaps with sibling candidate records too.

A test-only exception would silently weaken that requirement. Changing the
pinned census policy or shared ownership evidence is outside this assignment.
The original test remains untouched and continues to fail. Following the
explicit fallback, this packet recovers a different function in the same
serialization area. It does not claim to repair the blocker or historical
registry state. Replay uses current focused records, not historical Git objects.

## New observations

* Full `.text` FDE `0x23cd2b0..0x23cd2c1`, 17 bytes, unwind index 19730.
  This is an actual FDE, not an inferred interval between start seeds.
* The complete instruction sequence is a seven-byte RIP-relative `lea rdx`,
  a five-byte `mov ecx,12`, and a five-byte relative tail `jmp`.
  The pointer resolves to `.rodata` VA `0x5ed6a2`, exactly `BookOrderKey`.
  The tail target is `.text` VA `0x17d0760`.
* The adapter does not write memory, allocate a stack frame, call another
  function, or alter RDI/RSI/R8/R9. It sets RDX to the name pointer and RCX
  to 12 (the ECX write zero-extends), then forwards control and the existing
  return address to the helper. Flags are unchanged by these three instructions.
* The helper first checks RCX against 10 before comparing `_ExtStruct`.
  Length 12 forces the non-extension branch to `0x17d078b`. This observation
  is confined to the recorded 45-byte helper prefix; the full helper behavior
  is not claimed recovered.
* Two instruction-aligned direct callers were found: call `0x18f98ba` within
  FDE `0x18f96e0..0x18f9fb1`, and call `0x1a9d295` within FDE
  `0x1a9cc10..0x1a9d51b`. Replay checks their entire body hashes, FDE bounds
  and linear instruction decoding at the call sites. No indirect-caller
  completeness is claimed.

Inference: this is a type-name adapter in a deserialization path, rather than
one of the nearby Serialize implementations. The name and `_ExtStruct`
selection support that interpretation; the original Rust symbol, concrete
value layout and full helper return/error semantics remain unresolved.

The prior residual ledger lists this FDE only with a neighbour-based dependency
inference, and vendored-crates-owner-evidence/functions.tsv marks it undecided.
Those records are leads, not ownership or recovered semantics. This packet
adds exact name/ABI/tail-target and caller evidence. At replay time there is no
intersection with 119,825 materialized registry windows or 110,350 intervals
from manifested sibling records.json/census.json files. Nothing is registered
or credited as compiled Rust equivalence. Other packet formats are not an
exhaustive semantic ownership index; the focused address search is documented
in commands.txt. No source bodies or relocation masks are transplanted.

## Reproduce and controls

From repository root, with Python 3, capstone and the repository's FDE parser:

    python3 -B research/work-items/RE-001-i3929-w14n17-book-order-key/replay.py

No arguments, network, compiler, cached work/index files or Git history are
needed by replay. It authenticates the whole artifact, parses current FDEs,
checks each adapter instruction/operand and the exact literal/helper prefix,
checks callers and materialized ownership, and reestablishes the retained
blocker against current records and bytes. findings.json contains focused
byte observations, not a full-registry hash. Hex bytes are inspection evidence,
not executable reconstruction. fde-records.json retains the initial index
observations; replay independently parses the ELF each time.

24 negative controls reject all 17 one-byte adapter mutations, truncated and
extended bodies, changed literal, shortened FDE, injected exact and partial
ownership overlaps, and a whole-artifact mutation outside the adapter.
Adjacent nonoverlapping intervals are accepted. Existing byte-level census
controls are not removed, skipped, patched or claimed passing.

Initial make doctor/verify passed (initial-checks.log). Focused regression
failed as above. replay-result.json records the passing bounded analysis.
The development replay initially used an off-by-one index for the helper's
movabs literal; this assertion was corrected to the decoded instruction's
actual immediate (offset 16), without changing any target expectation.
Final verification and the repeated unchanged regression are recorded beside
this file. Full regression is assigned to the coordinator and was not run.

## Limitations and next question

This is one static function recovery, not a Rust implementation, behavior
execution, whole helper recovery, serializer equivalence or milestone gate.
Caller types, indirect callers, helper closure, and source/build provenance
remain open. Next: recover the normal helper path after `0x17d078b` and its
value layout, independently of its extension sentinel branch. The original
wave2 sibling-overlap policy remains an unresolved regression blocker.
