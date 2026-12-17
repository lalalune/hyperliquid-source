# RE-010 #3917: event-record ownership and complete sequence expectations

- Component: bridge event/request decode ownership; Linux x86-64 node #115.
- Target: `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base: `19f8801cc` (round-seven branch from fetched main).
- Status: new static ownership and source-backed data closure. No gate changes.

## Question and overlap

Prior worker packets stop at the unit-event wrappers. This packet binds those
wrappers to the enclosing record's map field ordinal two (`e`) and sequence
position two. It also closes the record's short-sequence expectation objects,
including their complete vtables, relocated pointers and formatting callee.

Checked all-branch #3917 history, prior worker commits (including unintegrated
`286f312ca`), latest main, seed catalogue and registry shards. The seed catalogue
has no inferred address seeds. The three enclosing 7,037-byte readers already
have masked code comparisons in `RE-008-alt-global-votes/census.json`, attributed
to `EthEventId`. Its comparator checks relocated-data membership, not the
contents of these descriptors/vtables. The new pointer chain ties the
`EthEventId` diagnostic directly to each reader instead of assigning that name
from a nearby literal or matching field count. `RE-008-alt-bridge-records` already
identifies the five fields and aliases. `RE-001-i3917-bridge-relocations-raw-equal`
already compares the field-name visitor and its tables. `RE-010-node115-variant-generic-errors` references the first shared vtable in
a different error chain; it does not compare the complete source-backed object.
Those results, generic
formatter code and previously compared reader bodies receive no new coverage
credit here. The new objects differ from the EOF descriptors and enum tables
in the previous worker's `bridge-ownership-error-data` packet.

## Binary observations

Coordinates are original ELF virtual addresses, ends exclusive. Replay parses
actual `.eh_frame` FDEs, authenticates the artifact, decodes each full selected
body, and verifies direct branch destinations are instruction boundaries.
`observations.json` contains exact FDE/LSDA addresses, complete body hashes,
direct CFG edge counts/hashes, selected call/data destinations and original
object bytes. `selected.tsv` retains instruction bytes with no trailing spaces.

| Enclosing record reader | Event wrapper | Map / sequence call offsets |
|---|---|---|
| `0x1b18ec0..0x1b1aa3d` | `0x17b2160` | `+0x3bb`, `+0x1601` |
| `0x31e8440..0x31e9fbd` | `0x2f3e1b0` | `+0x3bb`, `+0x1601` |
| `0x48fc5f0..0x48fe16d` | `0x478e610` | `+0x3bb`, `+0x1601` |

The map dispatch's slot two reaches the event arm. That arm requires the saved
event byte to be sentinel 6; otherwise it selects the literal `e` for duplicate
field reporting. The actual call passes the reader and a stack result buffer.
Tag 9 transfers the returned variant byte into the saved event register and
continues the map loop. Other tags take the record's error path. This identifies
an event-kind field, rather than a whole bridge request payload.

Assumptions for the short-sequence interpretation: a valid reader, successful
recursion entry, and successful decoding of the present prefix fields. The
existing reader-source match supplies the sequence-count variable attribution;
this packet checks its five comparisons and destinations directly. Malformed
prefix fields may return an earlier error.

The sequence path requires at least three fields before the event call. It
reads tag and variant from the stack result, forwards non-9 results, and tests
the sentinel before moving to element three. Five boundary branches compare
the declared sequence count against 0, 1, 2, 3 and 4. Their error blocks all
pass the corresponding count, the same record descriptor and the same vtable
to one per-copy error helper. Thus **15 argument/branch paths and six event
calls** are checked, not executed. Count five escapes these short-sequence
branches; its complete parsing behavior is outside the target claim.

## Complete source-backed data comparison

`probe.rs` independently declares the established record schema and a Rust
`&str`/`dyn serde::de::Expected` witness. Public Serde supplies the trait method.
The compiler provides sized `STT_OBJECT` symbols for the 16-byte string
descriptor and 32-byte vtable, plus one complete 33-byte string section. The vtable's method is a complete 23-byte
`STT_FUNC`, with no ELF code relocations, matching the target's actual FDE.

Each target descriptor has raw words `(0, 33)` and one symbol-zero
`R_X86_64_RELATIVE` at offset zero resolving all bytes of
`struct EthEventId with 5 elements`. Each vtable has raw words `(0, 16, 8, 0)`
and exactly one such relocation at +24 to the matching formatter. The compiler
uses `R_X86_64_64` for each pointer. Null drop slot, object size, alignment,
pointer domains and complete referenced text/method bytes are all checked.
The complete target objects are:

| Descriptor | Vtable | Referenced text |
|---|---|---|
| `0x641d050` | `0x641ce90` | `0x5c8d28` |
| `0x64626e0` | `0x64624d0` | `0x79367d` |
| `0x6497aa8` | `0x64978f8` | `0x90e935` |

All vtables resolve to `0x5c4f180..0x5c4f197`. The selected denominator is
243 data bytes plus that existing 23-byte dependency helper, with all six
pointer relocations checked separately. No new code-coverage credit is claimed.
There are no normalization masks or transplanted code bytes. The formatter
loads the string pointer/length and tail-dispatches through the supplied
Formatter's output method; that runtime output implementation is not compared.
Target data sizes are bound to the complete compiler objects and target use,
not invented target symbols or a claim about a stable public Rust ABI.

Two fresh offline builds must independently produce identical selected object
bytes and relocation shapes. Only the two authored source tests execute. They
cover all declared short sequence counts plus the exact-width boundary, all
six known event variants through both aliases, duplicate aliases, and a missing
event field. The generic hash field is instantiated as `String` in this test
harness; **hash decoding and whole record code identity are not claimed**.
Source errors corroborate the diagnostics; the captured error constructor is
not executed or fully reconstructed by this packet.

## Replay and controls

From repository root, without arguments or tracked-file writes:

```sh
python3 -B research/work-items/RE-010-i3917-bridge-ownership-record-expectations/replay.py
(cd research/work-items/RE-010-i3917-bridge-ownership-record-expectations && sha256sum -c MANIFEST.sha256)
```

Requirements: Python 3, Capstone, pyelftools, Rust 1.95.0, and the repository's
licensed vendored dependencies. `Cargo.lock` pins the actual graph. Builds use
opt-level 3, overflow checks, ThinLTO, 16 codegen units, save-temps and path
remapping, with at most two build jobs. Scratch builds/logs stay under ignored
`work/worker31-round7/`. Input hashes are in `inputs.json`. `--record` is an
explicit evidence-authoring mode; normal replay compares records exactly.

The unmodified target is the positive control. Negative controls independently
flip every compared object byte, shift each data pointer relocation, and alter
sequence boundaries/count arguments, the duplicate sentinel and event calls.
They run after digest authentication, so rejection tests the actual assertions.
All 266 object-byte mutations, six pointer shifts, and 42 code mutations were
rejected. Exact counts are in `observations.json` and `offline.log`. No node instructions
are executed or emulated, no network beyond authorized Git fetch is used.

Initial exploration named a scratch script `inspect.py`, shadowing Python's
standard module and failing Capstone import; renaming the scratch script fixed
it. The first source extraction rejected an unsized section-only duplicate
vtable. The selector now requires the complete 32-byte object symbol; another
compiler object supplies it. A second extraction attempt required a sized symbol for the string, but LLVM
uses a section symbol for that complete 33-byte literal; the check now verifies
its section extent and descriptor length. None of these failures counted as validation.

`make doctor verify`, `make -j2 reproduce`, fresh replay and manifest results
are in `verification.txt`; verbose logs remain under `work/`. Full suite and
catalogue checks remain coordinator-owned. No shared source, prior packet,
registry, generated file or gate was edited.

Pre-commit freshness: a second `git fetch origin main` did not return promptly.
The bounded retry, `timeout 60 git fetch origin main`, exited **124** with no
diagnostic output. At the recorded check, `origin/main` remained `19f8801cc`.
Initial branch creation used a successful fetch; newer upstream overlap could
not be certified before this increment. No push, merge or rebase was performed.

## Remaining gaps

The complete record decoder, hash parser, invalid-length/duplicate/missing-field
constructors, allocator/unwind semantics, all external reader operands, and
BridgeRequest payload ownership remain open. The recorded LSDAs are identity
metadata, not decoded exception semantics. The six selected incoming edges do
not prove an exhaustive indirect/tail-call census. Full bridge identity remains
unproved. Next question: close the three per-copy invalid-length error helpers
and connect the record reader to its outer request or state owner.
