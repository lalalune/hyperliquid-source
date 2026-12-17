# RE-010 #3924: arm 75's guard and transfer boundaries in all three dispatch copies

Component: `action-dispatch`. Target: Linux x86-64 hl-node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source/reference baseline at final review:
`8409173c6cb66551396240d752e8c47772b1df9b`.
All addresses below are linked ELF VAs, with end-exclusive ranges.
Static inspection only; no captured code was executed or emulated.

## Question and increment

The existing `RE-010-node115-action-entry-inventory` leaves all three index-75
wrapper/handler relations `open`: its relation test accepts a direct call or
an uncommon shared callee, but not an intermediate adapter. This packet
closes those three local graph relations with actual adapter boundaries and
checks the equivalent inlined guards in the inner routers. It also follows
these handlers one layer below the earlier inventory, separating preparation
from conditional transfer execution.

This is not a discovery claim for the central EVM guard: it is already described
and compared in `RE-010-node115-fallible-handlers`; the recording guard is
compared in `RE-010-node115-recording-copies-2`, and the inlined central/timed
arms appear in `RE-010-node115-dispatch-switches-aligned`. The new proof joins
these paths across all three copies, explicitly falsifies adjacent-arm and
cross-boundary substitutions, and supplies a replayable downstream branch map.
No earlier packet or registry is modified.

## Observations

| Copy | Outer router | Wrapper | Separate guard FDE | Inner router | Handler FDE |
| --- | --- | --- | --- | --- | --- |
| central | `0x2bda7c0` | `0x2c04350` | `0x2399250..0x23992d1` | `0x2bdbaa0` | `0x2c33880..0x2c343a9` |
| timed | `0x54a3a00` | `0x54fb060` | `0x58c17e0..0x58c1861` | `0x55f99b0` | `0x5577ed0..0x55788d8` |
| recording | `0x54a2f90` | `0x553b0d0` | `0x58c1870..0x58c18f1` | `0x55faa80` | `0x55774c0..0x5577ec8` |

Each outer table's arm 75 calls its wrapper. Each wrapper has one entry-CFG-reachable direct call
to its guard and no direct call to its handler. Each 129-byte guard has exactly
one call, to that handler. The corresponding inner table arm calls the same
handler directly after testing the same state flag. Thus the extra boundary
is an outlined guard, not evidence of a mismatched action or an inlined handler.

The guards test a byte at state `+0x42ad` (central/timed) or `+0x4e1d`
(recording). Zero takes the branch that writes error word `0x92`; nonzero can
reach the handler. Local CFG walks verify that the disabled branch cannot
reach that handler, both for the separate guard and the inner arm. This is
structural reachability, not evidence that all enabled inputs succeed.

The handler then has two **separate** downstream calls:

| Copy | Preparation call site → FDE | Execution call site → FDE |
| --- | --- | --- |
| central | `0x2c34032 → 0x2c36330..0x2c36762` | `0x2c3413b → 0x2c343b0..0x2c36328` |
| timed | `0x55785f9 → 0x557cfa0..0x557d3d2` | `0x5578702 → 0x557ac40..0x557cf96` |
| recording | `0x5577be9 → 0x557d3e0..0x557d812` | `0x5577cf2 → 0x55788e0..0x557ac36` |

Immediately after preparation returns, all three handlers compare a stack
result **dword** with 1 and use `jne`. The unequal branch reaches execution;
the equal branch cannot reach it in the local normal-flow CFG. All three set
`r8d = 1` shortly before execution; no intervening instruction writes any
alias of that register. Preparation itself has no resolved direct
or RIP-relative call to execution. The functions must remain distinct in the
ownership graph; a prose sequence “preparation to execution” must not be
converted into an invented preparation→execution call edge.

All three handlers also call the same relocation-resolved helpers
`0x46dbba0` through slot `0x64e50f8` and `0x44daf80` through slot `0x64e7b68`.
The first has source-location references to `l1/src/exchange/impl_ledger.rs`
1812:45 and `l1/src/spot_meta.rs` 119:33. The central execution function has
references to `l1/src/exchange/impl_abstraction.rs` 276:28 and 279:28; all
three execution functions reference `l1/src/dex_registry/clearinghouses.rs`
11:29. Raw relocated descriptor bytes, text addresses and instruction xrefs
are retained. These are evidence of downstream domain integration, not proof
that a whole function belongs exclusively to a named source file.

## Replay and controls

From the repository root, with the authenticated artifact present:

```sh
python3 -B research/work-items/RE-010-i3924-action-dispatch-ownership-evm-guard-cone/check.py
cd research/work-items/RE-010-i3924-action-dispatch-ownership-evm-guard-cone
sha256sum -c MANIFEST.sha256
```

`check.py` independently reads the ELF, its relative relocations and actual
`.eh_frame` FDE extents via `tools/fde_extents.py`; it does not import the old
inventory's pairing heuristic or accept its rows as the oracle. It locates
each 92-entry relative jump table by decoded RIP-relative references and
requires every entry to land on a decoded instruction in that router. For
23 relevant FDEs it records whole-body hashes and exact file offsets, decodes
every byte, and checks internal direct branches land on instruction boundaries.
The selected arm prefixes, call sites and guard/result branches retain original
instruction bytes in `observations.json`. This is compact selected output,
not a whole-disassembly copy. `--record` regenerates that file explicitly.

All 33 negative controls reject: per copy, outer and inner adjacent indices
74/76 (12 total), wrong flag offset (3), wrong handler address (3), interior
FDE start (3), reversed outline guard opcode (3), jump-table landing shifted
one byte (3), FDE end truncated one byte (3), and reversed preparation-result
branch opcode (3). Mutations exist only in verifier memory. The correct
image passes before and after the controls.

Tools: Python 3.12.3, Capstone 5.0.7, pyelftools 0.33, GNU objdump 2.42; Linux x86-64.
Disassembly uses x86-64 Intel syntax. No build, compiler comparison, operand
normalization or masking is performed. The checks require no network.
`offline.log` records the focused replay and repository validation outcomes.

## Results, failures and remaining gaps

Three of three formerly open local pairs are connected through FDE-backed
guards; six guard sites and three preparation-result branches are checked.
23 FDE extents are inspected. These counts describe this cone only, not the
component's function denominator or reconstructed bytes. No gate change.

Initial investigation accidentally named a scratch script `inspect.py`,
shadowing Python's standard module during Capstone import. It failed; the
packet verifier has no such import. The first packet check also rejected an
incorrect assumed preparation→execution call edge. Target disassembly showed
that the caller owns the conditional sequence; the final check preserves the
absence of that direct edge as a negative result.

`make -j2 doctor verify` and `make -j2 reproduce` succeeded; full suite and
catalogue checks are delegated to the coordinator as assigned. The initial
`git pull --ff-only origin main` failed with `fatal: fetch-pack: invalid
index-pack output`; a bounded subsequent fetch timed out (124). The checkout
HEAD changed during investigation from `1adeb7f9141e8f00ffc700769619bc631a1c700f`
to the baseline above. Relevant parser and prior-packet files were unchanged
between those revisions. The final `git fetch origin main` succeeded at
`8c8afa0b93dc9747fbf5c51559119e6772b4530f`. Comparing newer work found only
an unrelated isolated-reserve RE-010 packet; no dispatch-cone or parser overlap.
The failed earlier attempts are retained in `offline.log`.

Inference: index 75's name `send_to_evm_with_data` is inherited from the switch
packet. “Preparation”, “execution”, and “guard” describe observed call roles;
original Rust names and types are not recovered here. Location records may
come from inlining and do not establish exclusive ownership.

Unknowns: dynamic/register-indirect callees, preparation's internal jump table,
full helper semantics, other callers, exception/LSDA edges, state invariants,
source-level equivalence and whole-component identity. The local CFG treats
calls as returning and does not emulate them. A resolved call census does not
exclude additional dynamically selected calls. Next: resolve the preparation
jump table and payload-dependent indirect calls before extending ownership
past these domain boundaries.
