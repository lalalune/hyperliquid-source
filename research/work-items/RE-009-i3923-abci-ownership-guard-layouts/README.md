# RE-009 #3923: six guard fields distinguish two ABCI writer input layouts

- Component: `abci`; static state-serialization ownership, no leaf construction.
- Target: Linux x86-64 hl-node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Initial evidence review: `1adeb7f9141e8f00ffc700769619bc631a1c700f`.
- Final replay baseline: `8c8afa0b93dc9747fbf5c51559119e6772b4530f`.
  The intervening main changes were inspected; none overlap this field mapping.
- Status: binary observations and bounded layout inference; no implementation,
  byte-identity credit, registry edits, or gate changes.

## Missing proof resolved

The prior `RE-009-node115-abci-third-writer-field-copies` packet establishes
field-helper relationships but explicitly leaves the enclosing `0x3c13960`
writer unclaimed. `RE-009-node115-rmp-exchange-bucket-guards` maps these six
fields in another layout; `RE-009-i3923-abci-exchange-locus-wave6` compares
`0x2c6bee0`. Neither supplies this paired argument-offset proof. The seed
catalogue has no inferred address candidates; the component catalogue assigns
state serialization to `abci`. Existing evidence was searched before selecting
this question, including the third-writer, BucketGuard and state-wrapper packets.

The same six named fields reach the corresponding BucketGuard writer from two
**different input layouts**. A reader or implementation cannot reuse the field
offsets solely because the keys and helper shapes match:

| Named field | `0x3c13960` dereferenced input | `0x2c6bee0` direct input |
| --- | ---: | ---: |
| funding_distribute_guard | +0x2638 | +0x4158 |
| funding_update_guard | +0x2648 | +0x4168 |
| cancel_aggressive_orders_at_open_interest_cap_guard | +0x2658 | +0x4178 |
| book_empty_user_states_pruning_guard | +0x2668 | +0x4188 |
| begin_block_logic_guard | +0x2678 | +0x4198 |
| hip3_stale_mark_px_guard | +0x26b8 | +0x41d8 |

All six differences are `0x1b20`. This is **not a whole-object translation**:
`bridge2` is passed at +0xba0 in both, and `c_staking` at +0xd88 in both.
These controls bind the exact callee key and length as well as the parent
argument; they do not infer field identity from equal offsets alone.
The cause of the displaced region and the complete layout remain unknown.

## Evidence

All addresses are original ELF VAs, not rebased analysis addresses.
`observations.json` stores original FDE record VAs, extents, whole-body hashes,
12 key/offset/call bindings, tool identity and check counts. `instructions.tsv`
keeps only the selected original instruction bytes and disassembly.

- Third writer FDE: `0x3c13960..0x3c154c1` (7,009 bytes). The checked incoming
  call is `0x422ee82` in generic state writer `0x422ed40`. The third writer saves
  RSI in R15, then dereferences `[r15]` at `0x3c139da`. All six argument
  addresses derive from that dereferenced object, not its wrapper address.
- Standalone writer FDE: `0x2c6bee0..0x2c6c800` (2,336 bytes). It saves RSI
  directly in R14. The checked wrapper call at `0x22ebe5a` passes the pointer
  dereferenced at `0x22ebe2d`. No global source type identity is inferred.
- The first guard is called directly: `0x3c14bfc -> 0x4229ed0` and
  `0x2c6c09b -> 0x2c7dd90`. Each remaining selected key passes the field pointer
  in R8 through `0x3d35370` or `0x2ce8ce0`, respectively.
- Both 86-byte wrappers preserve R8 in RBX, optionally write the caller's exact
  key slice, then tail-jump to their 271-byte guard writer with RSI=RBX. The
  config-byte-zero branch skips the key; key result 2 continues, other results
  enter the error return. The field address is neither dereferenced nor rebased
  in these wrappers. The preserved input base register has no intervening
  non-epilogue writes through the last selected guard call.
- Both guard bodies load the +8 word before the +0 word. Their complete wire
  semantics belong to `RE-009-node115-abci-bucket-guard-rmp-serialize`; this
  packet adds caller ownership and layout joins, not a new codec claim.

The verifier decodes complete root and wrapper FDE extents and validates root
`.text` membership. FDEs come from the existing `tools/fde_extents.py` parser,
not a next-start approximation; the parser hash is recorded. The local index
file was absent, so no index-boundary assumption is used. Selected call edges
and wrapper branches are checked; this is not an exhaustive whole-node xref
census or full CFG proof. No normalization masks or transplanted bytes.

## Reproduce and controls

From the repository root on the authorized Boat Linux checkout:

```sh
python3 -B research/work-items/RE-009-i3923-abci-ownership-guard-layouts/check.py
(cd research/work-items/RE-009-i3923-abci-ownership-guard-layouts && sha256sum -c MANIFEST.sha256)
```

Requires Python 3, pyelftools and Capstone (recorded run: 5.0.7). Only the local
ELF and repository files are read. `--record` explicitly regenerates the two
observation files; ordinary replay compares them without writing. The checker
uses explicit exceptions, so `python3 -O` does not disable validation.

Positive checks cover 12/12 selected key-to-field bindings and both forwarding
wrappers. Thirty-six in-memory corruption controls independently alter a field
displacement, key address or call destination at each binding; decoded operands
and key bytes reject all 36. The unchanged-offset controls reject the proposed
global `0x1b20` translation. Named/positional and key-success/error branch targets
are checked statically; no captured instruction is executed or emulated.

`verification.txt` records commands, actual outcomes, baseline failures and
network retry outcomes. `make doctor verify` and `make reproduce` passed.
`doctor` reports analysis ready but exact rebuild not ready, including missing
pinned 1.94.1 toolchain; no build was needed or attempted. The initial pyelftools
whole-CFI decode was stopped after making no progress; replay uses the existing
bounded-format FDE parser. Development checks also caught an end-of-function
base-register adjustment and initially incorrect load-register assumptions;
final checks restrict preservation to the selected call interval and verify the
actual R12/RDX loads.

## Remaining gaps

No independently built Rust comparison is claimed here. No heap-ownership,
concurrent-state, crash-persistence, deserialization, snapshot compatibility,
full field schema, helper closure, relocation, vtable, or whole-ELF identity
claim follows from these offsets. The packet uses "ownership" to mean the
proven input object supplying each serialized field. Next question: identify
the intervening member(s) that explain the shifted region, while preserving the
two unchanged-offset anchors; do not apply a uniform rebase to the entire object.
