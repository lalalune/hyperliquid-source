# RE-008 #3928: complete retirement-expiry collector compiler comparison

Component: staking. Sole target Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout and exact focused prior records are in inputs.json.
Static inspection only; only newly authored Rust tests execute.

## New result and ownership

The unregister retirement writer records signer, owner and last history stamp.
The history-advance caller later collects the signer keys whose stamp is
strictly below its selected history key. Earlier retirement-expiry evidence
modeled that operation but retained a 992-byte collector candidate against the
893-byte native function. This packet supplies a complete 893-byte compiler
candidate: **865/865 nonrelocation bytes agree**, with all seven object operands
and original destinations checked. Raw equality is **866/893 bytes**.

Registry overlap review on the coordinator's supplied snapshot found no window
intersecting `0x3d6c410..0x3d6c78d`. inputs.json retains the prior negative
records, empty seed catalogue and precise existing helper registrations,
without pinning a mutable whole registry. The previously reported unregister
removal-ownership result is not repeated or restored. No existing source,
registry, catalogue, gate or previous evidence is modified.

probe.rs is an independent MIT Rust candidate within this packet. Its only
library dependency is the pinned rustc 1.95.0 std/sysroot. The collector is an
alloc `SpecFromIterNested::from_iter` specialization containing an independently
authored retirement filter and hybrid iterator; it is not 893 bytes of wholly
new first-party library code. Rust alloc/core retain their upstream licenses.
The minimal object reader reuses the repository's MIT batch-1 parser approach.
No original private source, assembly patching or target-byte transplantation.

## Reproduce

From repository root, offline on Linux x86-64:

```sh
python3 -B research/work-items/RE-008-i3928-staking-rebuild-expiry-collector/replay.py
(cd research/work-items/RE-008-i3928-staking-rebuild-expiry-collector && sha256sum -c MANIFEST.sha256)
```

No required arguments, historical Git objects, other packets or production
source are needed. Requirements: installed rustc 1.95.0, Python, pyelftools,
Capstone 5.0.7 and the authenticated artifact. Builds run sequentially with
two codegen units, opt-level 3, overflow checks, PIE and ThinLTO. Only the
staticlib link completes ThinLTO; the exploratory rlib was not equivalent.
No dependencies are downloaded. Compiler binaries/objects and detailed mutation
logs stay under ignored work/w36-expiry-collector. results.json preserves
unmodified compiler bytes, exact flags, versions and focused input hashes.
The replay compares its result with the saved record and verifies full ELF
identity before reading instructions.

Two differently named build directories must produce identical comparisons.
Additionally, validation.txt records two isolated checkout roots containing
only this packet and a hard link to the target artifact (read only by replay). Python
compares complete result files independently of any crate/registry hashes.
The static source is compiled using the same relative filename in each root;
no machine-specific Cargo cache path is a permanent input.

## Original observations

All coordinates are link-time ELF VAs, end-exclusive. The collector's actual
FDE is `0x3d6c410..0x3d6c78d` (893 bytes). The replay resolves its entry from
.eh_frame_hdr, decodes the selected FDE/CIE with pyelftools, checks complete
instruction decoding and every internal direct branch target. original.tsv
retains the full small function with original instruction bytes; results.json
records its CFG edges. The incoming call at `0x3c3fdad` is validated by decoding
its enclosing history-advance FDE from `0x3c3f780`, not from a guessed mid-body
boundary. This is a focused xref, not a whole-node caller census.

The iterator tag 2 selects two physical ring spans; other valid tags select
the B-tree iterator. A ring row is 56 bytes: a 20-byte signer followed by an
8-aligned 32-byte value, whose first word is the history stamp and remaining
20 meaningful bytes are owner. The threshold pointer is at iterator +72.
Unsigned strict-above tests at `0x3d6c4a7`, `0x3d6c4f9`, `0x3d6c64c` and
`0x3d6c67f` select signer copies. Equality remains unexpired. Empty/no-match
returns capacity 0, pointer 1, length 0. First hit allocates 80 bytes, capacity
4, then copies all 20 signer bytes. Later hits reserve as needed. These are
native observations supporting the candidate layouts, not recovered names.

## Relocations and explicit gaps

Exactly seven four-byte object operands are excluded, at offsets
132, 304, 548, 729, 845, 881 and 889. The opcode, relocation type, addend -4,
source symbol and original displacement destination are checked separately:

| Offsets | Original destination | Compiled destination / qualification |
| --- | --- | --- |
| 132, 548 | `0x37c3db0` tree iterator | Real compiled tree_step wrapper, then actual Iter::next |
| 304 | slot `0x64df480` → `0x6355830` | `_rjem_malloc` |
| 729 | `0x43bd910` | RawVec reserve implementation |
| 845 | slot `0x64df498` → `0x141e264` | RawVec handle_error |
| 881 | slot `0x64df4a0` → `0x635de30` | `_rjem_sdallocx` |
| 889 | PLT `0x63f0a50` | `_Unwind_Resume` |

The compiled tree_step is an **extra five-byte tail-jump wrapper**; the target
calls Iter::next directly. This is a qualified body comparison, not linked
identity or an exact direct call-edge match. The wrapper's actual relocation
resolves to the same build's 552-byte iterator. Its 536 nonrelocation bytes
agree with `0x37c3db0`; reserve's 130 nonrelocation bytes agree with the 142-byte
`0x43bd910`. Those previously registered helper bodies gain no coverage.
Their actual relocation records and target destinations are retained as
supporting comparisons, but helper Location data, grow implementation, imported
allocator bodies, panic handling and unwind metadata are not closed here.
The 73-byte exported expired wrapper exists to retain the specialization and
is not compared with a target function. No full caller reconstruction is claimed.

## Boundary and corruption checks

28,000 collector cases cover ring/tree inputs, both tree insertion orders,
empty/singleton and lengths through 256, Vec capacity/growth boundaries,
physical head shifts and spare capacity (12,200 wrapped cases), all/no/mixed matches, equality,
zero, high-bit and u64::MAX thresholds, and descending stamps. An independent
fixture enumeration supplies expected ordered signer keys. Entire input
containers remain unchanged. Another 1,722 tests consume front/back prefixes
of both iterators, distinguish keys only at byte 19, and distinguish signer
from owner. Runtime layout assertions check the 56-byte row and 32-byte value.

Three separately compiled incorrect sources fail Rust assertions with exit
101 and fail the actual byte comparator: inclusive expiry, owner copied instead
of signer, and backward tree iteration. The same checker rejects all 865
single-byte nonrelocation corruptions, seven redirected original operands,
seven wrong object addends, seven wrong symbol bindings and a truncated body.
These are compiler/fixture and static sensitivity controls, not target execution
or emulation. Synthetic fixtures assume valid owned sorted maps, consistent
native iterators and successful allocation; malformed pointers are not run.

## Negative results, verification and limits

Exploratory results are retained in exploratory.txt. Direct tree invocation
produced a 1,025-byte collector at inline thresholds 75/100/150; it did not
remove the wrapper while preserving the match. The matching build retains the
wrapper honestly. The earlier 992-byte model is preserved as prior evidence.

make doctor passed. make verify failed on a pre-existing packet digest mismatch
for src/node115-base/src/l1_map.rs; no bypass or shared-file repair was made.
Exact final commands, focused results and isolated-path checks are recorded
in validation.txt and offline.log. Full suite/catalogue belong to the
coordinator. No inventory/literal analysis changed, so make reproduce does not
apply. No gate change or full function-linked, action, component or ELF identity
claim. Next eliminate the tree wrapper without losing the complete collector
match, then bind allocator/error/unwind dependencies and the history caller.
