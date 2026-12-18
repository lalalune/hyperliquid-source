# RE-001 / #11361 / #3929: owned question detail in settledOutcome

Component: info-api. Worker 41. Linux x86-64 hl-node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Selected native function: **0x2f173b0..0x2f175d5**, 549-byte complete FDE,
ELF virtual addresses. Independently authored MIT Rust: `detail.rs`.

The bounded question is how the follow-up question query converts its borrowed
result into an owned response. The new candidate implements normal return paths:
forward other query results, preserve the two question variants and their u64
payload, clone both strings, and return absent detail for the remaining tag.
This is a state-to-response conversion, not the JSON writer recovered in the
previous worker packet at 0x2f162c0. No HTTP or integrated-node edits occur.
No numerical reconstruction credit or full-scope gate is requested.

## Before and after

The coordinator and locally available origin/main registries have no overlapping
window. `duplicate-check.json` records their exact commits and the current HEAD.
The existing `RE-015-node115-info-api-identity-batch-5` README mentions this
function's detail layout; its reconstruction covers the async outer function
and destructor, not this conversion. Searches of README/Rust sources in the
coordinator reference found only that layout reference. The prior worker targets
0x2f19330 and 0x2f162c0, reserved 0x3eca790, and margin_tiers.rs are excluded.
No existing source, dependency, manifest, or evidence file was modified.

The checkout was dirty with an untracked prior worker packet. Per assignment,
the existing branch was retained and that packet was left untouched. The named
coordinator reference and local main were inspected without fetching or pulling.
This packet now supplies an independently executable Rust conversion and a
static instruction comparator for the previously unreconstructed function.

## Observed ownership chain

`evidence.json` pins precise binary ranges, relocation records and actual FDE
prefixes/header records. `target.asm` contains the entire selected body,
including its unmodeled unwind tail. `ownership.asm` retains focused call sites.
Replay authenticates the full ELF and all retained bytes; there is no dependency
on a mutable full catalogue, registry hash, or historical Git object.

The request-name entry at 0x643ace0 resolves through its relative relocation to
`settledOutcome`. Request slot 48 at 0x600120 dispatches to 0x2975ca3; the
call at 0x2975ce2 reaches the inline future 0x29698d0. Its second boxed query
uses vtable 0x64431b0 and polls slot +24. That slot's relative relocation
resolves to 0x297e840. This outer poll loads vtable 0x64428c0; its +24 slot
resolves to 0x2979e70. The call at 0x2979edf reaches 0x29c7e40, whose call
at 0x29c7eba reaches 0x2a3ceb0. Calls at 0x2a3d236 and 0x2a3d3bd use
GOT slot 0x64e7070, whose relative relocation resolves to the selected function.
These are binary-backed ancestry observations; no async query is executed.

## Native conversion observations

The first call at 0x2f173d2 uses slot 0x64e8be0, resolving to 0x469b1d0.
It receives the incoming arguments reordered as RSI, RCX, RDX and returns its
result into the local stack buffer. Its state lookup is a fixture boundary.

* A low 16-bit result tag other than 0x1a2 is forwarded by copying all 112
  bytes of the helper's result into the destination, including the leading tag.
* For tag 0x1a2, the first payload word is tested against 0 and 1. Both branches
  copy its two-word tagged payload and clone two borrowed strings. The borrowed
  record pointer is at helper-result +24. Its string pointers/lengths are at
  +8/+16 and +32/+40. Input capacities are not used for the clones.
* Each nonempty string is allocated to its length and copied with the memcpy
  helper. Empty strings use pointer sentinel 1 and zero capacity/length. The
  output has outer tag +0, detail tag/payload +8/+16, and the string triples
  at +24 and +48. Each triple is capacity, pointer, length.
* Any other 64-bit detail tag writes 2 at destination +8 and 0x1a2 at +0,
  leaving the rest untouched. Tag 2 is the inferred valid absent variant;
  arbitrary other bit patterns are tested as machine-level controls, not valid
  native Rust enum values.
* First- or second-string allocation failure calls slot 0x64df498 with alignment
  1 and the requested length. The replay stops at that helper boundary.
* The normal return register contains the destination address.

The source names `Query`, `Owned`, `Question`, `name`, and `description` are
inferred names. Native identifiers are unknown. The two strings' field names
are consistent with the downstream question metadata serializer; the conversion
itself only establishes their order, byte lengths, and ownership transfers.

## Implementation and replay

Run at repository root, with no required arguments:

```sh
python3 research/work-items/RE-001-i11361-w13n41-question-detail/replay.py
(cd research/work-items/RE-001-i11361-w13n41-question-detail && sha256sum -c MANIFEST.sha256)
```

`capture.py` regenerates the focused extraction from the local #115 ELF and
records the duplicate audit. It is not required by replay. `model.py` decodes
and interprets the selected instructions with Capstone, including XMM copies,
branches, register widths, input preservation, output sentinel bytes, allocator
calls and memcpy. It never executes captured instructions. Replay compiles only
new MIT Rust via `rustc --edition=2021 -C opt-level=3`; there are no external
Rust dependencies or invented Cargo graph. Tool versions are in `tools.log`.

`convert` uses typed Rust enums and owned byte vectors. The executable's adapter
packs its results into the observed destination layout for comparison. Synthetic
allocation addresses are deterministic fixture identifiers in both adapters;
real heap pointer identity and a native ABI for the Rust enums are not claimed.
The 112-byte error fixtures have all bytes initialized deliberately. Preservation
of those fixture bytes does not assert that native padding carries meaningful
information. Input text fixtures are synthetic, including empty, ASCII, escaped
characters, embedded NUL, Unicode, and 4096-byte strings. No user state is used.

`offline.log` retains the complete results:

* 1,840 exact modeled output comparisons, including both variants, zero,
  UINT32_MAX, UINT32_MAX+1, 2^63 and UINT64_MAX payloads; independent empty/
  nonempty string combinations; 260 distinct non-success result tags; absent
  tags; and first/second allocation failure fixtures.
* Three Rust unit tests check independent ownership after input mutation,
  absent-detail allocation avoidance, and allocation order.
* Four evidence corruptions (digest, bytes, FDE extent, relocation), four Rust
  mutants (tag, payload, string selection, error preservation), and four native
  instruction mutants (result tag, variant, name length, output offset) are
  rejected. Instruction mutants deliberately bypass integrity verification to
  test the semantic comparator itself.
* 129 of 141 decoded instructions are visited. The 12 unvisited instructions
  are the continuation after the assumed nonreturning allocation-error helper,
  trap, and exception cleanup/resume tail. Their addresses remain in the log.

The complete Rust `convert` symbol measures 509 bytes; the target FDE is 549
bytes. Raw bodies differ. Full body hashes are retained in the replay logs.
No compiled bytes are normalized, transplanted, truncated or padded; no aligned
byte score is reported. This is semantic evidence at explicit helper boundaries.

`relocation.log` retains successful replays from two different absolute isolated
roots, each containing only this packet's four necessary inputs (`detail.rs`,
`model.py`, `replay.py`, `evidence.json`) and the authenticated ELF. Temporary
roots were removed. This does not depend on machine-specific Cargo paths.

## Checks, negative results, and remaining gaps

`make doctor` and `make verify` passed before implementation (10,685 manifests,
77,799 entries checked). Doctor reports analysis-ready, not exact-rebuild-ready;
Ghidra is unavailable. GNU binutils, Capstone, and pyelftools provide the static
observations. `make reproduce` passed; its raw output is in `reproduce.log`.
`make catalogue-check` failed on the existing stale
`research/catalogue/byte-coverage.json`; its raw output is retained in
`catalogue-check.log`. No shared catalogue was regenerated. The broad make test
was intentionally not run per coordinator instruction. The focused packet
manifest check and staged `git diff --check` passed before commit.

The first staged whitespace check found objdump trailing spaces; the retained
assembly text now strips trailing whitespace only, preserving instruction bytes.
The first replay failed because the relocation check incorrectly assumed all
helper relocations were relative relocations. `initial-failure.log` retains it.
The extractor now preserves the actual full relocation info; replay checks it
against the target. Lookup/vtable edges are relative, while an imported helper
can have a symbol-bearing relocation. No integrity check was disabled.

The lookup, allocation, memcpy, and allocation-error helper bodies are not
reconstructed. The model preserves registers except modeled return values;
actual helper clobbers are outside this test. Allocation-error unwind cleanup,
OOM termination, state lookup semantics, upstream async errors, ABI equivalence,
JSON formatting, data closure, helper closure, and integrated endpoint behavior
remain open. Valid Rust strings are represented as borrowed byte slices in this
standalone candidate; it does not validate native pointers or arbitrary corrupt
lengths. Noncanonical tag controls establish only the observed machine branches.

Next bounded task: recover the state lookup at 0x469b1d0 and close the borrowed
question-record lifetime and error-tag contracts independently.
