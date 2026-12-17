# RE-005 #3929: register-mediated outbound ownership in client-block decoding

- Component: serialization, with consensus/foundation boundaries.
- Target: Linux x86-64 hl-node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source/reference checkout: `1adeb7f9141e8f00ffc700769619bc631a1c700f`.
- Status: static observations and contextual call bindings; no new wire grammar,
  Rust reconstruction, runtime behavior, identity credit or gate change.
- Authorship: independently authored MIT analysis; bounds/hashes are credited to
  the existing MIT ClientBlocks grammar packet, then revalidated from the ELF.

## Missing proof and overlap

`RE-001-node115-client-block-success-grammar/records.json` leaves thirteen
register-indirect calls unresolved, even though its narrative identifies the
five selected element callbacks. This packet adds a replayable reaching-definition
proof for twelve of those thirteen sites, using complete instruction decoding,
normal CFG joins, SysV call clobbers and ELF relocation metadata. It closes the
machine-level distinction between element callback, imported copy and payload
release for these sites. It does not re-claim the prior grammar or budget work.

Reviewed overlap: the grammar, gossip-response composition, serialization mapped
inventory, clientblocks vector/attachment budget and vec-key32-arc-decode packets;
repository searches for the selected call-site addresses; current byte-window
registry and all its shards. The seed catalogue contains no inferred address
seeds. The vec-key32-arc packet studies `0x232dd30`, not this vector's register
calls. Other Arc packets already identify the shared drop helper; that identity
is credited, not claimed as newly discovered. See `freshness.log` for the required
pre-commit fetch result; unsuccessful networking limits latest-main overlap checks.

## Findings

All addresses are original ELF VAs, ends exclusive; no load-base adjustment.
`bounds.json` records FDE/LSDA metadata, file offsets and complete body hashes.
Thirteen FDEs (9,917 bytes) are inspected, including caller context and a 57-byte
release helper. This denominator is the inspection scope, not matched code.

| Register call sites | Proven source | Ownership implication |
| --- | --- | --- |
| `0x4fb788b`, `0x4fb78fb` | `r12`, load at `0x4fb787f` | `memcpy` import |
| `0x4fb7a64`, `0x4fb7ac2` | `r14`, load at `0x4fb7a5d` | `memcpy` import |
| `0x4fbb13d`, `0x4fbb1a6` | `r12`, load at `0x4fbb131` | `memcpy` import |
| `0x5825046` | entry `rdx` retained in `r14` | selected client callback `0x5ab7f10` |
| `0x5825fd7` | entry `rdx` retained in `r14` | selected QC-row callback `0x5820e50` |
| `0x5825a69` | entry `rdx` retained in `r14` | selected TC-row callback `0x5820c70` |
| `0x5824470` | entry `rdx` retained in `r14` | selected hash callback `0x4e182e0` |
| `0x5824985` | entry `rdx` retained in `r14` | selected attachment callback `0x4e04e90` |
| `0x5824a6b` | `r12`, load at `0x5824a45` | payload release `0x5a8e7c0` |

The six copy calls bind to slot `0x64df508`, whose relocation is
`R_X86_64_GLOB_DAT` (type 6), dynamic symbol `memcpy`, addend zero. This proves
import identity, not a fixed runtime libc address. The cleanup slot `0x64e4cb8`
has `R_X86_64_RELATIVE` (type 8), addend `0x5a8e7c0`.

The five contextual callback bindings are checked at caller sites `0x5aac979`,
`0x4de6489`, `0x5969038`, `0x59d5f13`, and `0x4fbaed0`. The checker requires a
singleton RIP-relative address provenance in `rdx` at each direct vector call,
and an exact callback FDE start. These are selected invocation bindings;
other callers of a generic vector may supply different callbacks.

The attachment error cleanup's selected helper `0x5a8e7c0..0x5a8e7f9` loads
its allocation through `[rdi]`, conditionally frees the buffer described at
allocation offsets `+0x10/+0x18`, decrements the weak count at `+8`, and frees
40 bytes when that count reaches zero (subject to its pointer sentinel guard).
Both release transfers use `0x64df4a0 -> 0x635de30`. The compact raw export
includes the whole 57-byte helper, without alignment padding. This corroborates
the existing Arc-byte-buffer interpretation and separates it from element decode.
The helper body is hash authenticated; its prose semantics are manual static
observations, not an independently implemented destructor.

Registry context at the base: the client/QC/TC/hash vectors are allocated to
serialization; attachment vector `0x5824840` is allocated to consensus;
`0x5a8e7c0` is allocated to foundation. The selected response/block/header/proof
caller FDEs have no exact-start registered window. Register-call resolution
provides concrete cross-boundary edges without transferring ownership or credit.

## Replay and controls

From the repository root, with the hydrated target and installed Python,
Capstone and pyelftools:

```sh
python3 -B research/work-items/RE-005-i3929-serialization-ownership-register-edges/check.py
sha256sum -c research/work-items/RE-005-i3929-serialization-ownership-register-edges/MANIFEST.sha256
```

`--write` regenerates observations and compact instruction evidence. The checker
uses `tools/fde_extents.py` to reparse actual unwind extents; it does not infer
function limits from comment seeds or executable membership. Capstone must decode
every byte in each FDE, including unreachable cleanup instructions. All transfers
and relevant RIP-relative definitions are retained in `selected-instructions.tsv`.
`observations.json` records call bindings, relocation types, CFG counts and controls.

Six controls bypass whole-image/body hashes and must reject: changed copy slot,
changed callback input register, changed call register, shifted callback address,
changed release relocation addend, and a truncated claimed FDE. A small independent
CFG fixture adds/removes a branch bypassing a definition: the join must preserve
both input and slot provenance, while the straight path yields a unique slot.
No target instructions are executed or emulated. No Rust builds or build jobs.

`make doctor verify` and `make reproduce` passed; excerpts and exact focused
results/tool versions are in `offline.log`. Full suite/catalogue checks remain
with the coordinator as assigned. Initial checker expectations incorrectly used
relocation type 7 for memcpy and assumed the remaining cleanup site unreachable
in the conservative CFG; both assertions failed and were corrected against ELF
metadata/control-flow evidence before recording successful results.

## Limits and next question

The thirteenth site, `0x5824b15`, is deliberately unresolved. The checker does
not model LSDA exception edges, stack spills/reloads, memory aliases, or noreturn
callee summaries. Calls conservatively fall through, so its normal-CFG
reachability flag is an overapproximation, not evidence of normal execution.
The successful twelve singleton results hold in that normal-flow model with
SysV callee-saved preservation and loader-established immutable relocation slots.
They do not prove all exceptional paths or dynamic interposition behavior.

No masks, normalized comparisons, source-byte matches, whole-ELF closure or
new completeness percentage are claimed. Next: parse this vector's LSDA call-site
entries and prove which cleanup paths preserve `r12` into `0x5824b15`, with
exceptional edges and noreturn boundaries explicit.
