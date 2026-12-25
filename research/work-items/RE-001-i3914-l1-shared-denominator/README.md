# RE-001 #3914: l1-shared function inventory against the owner table (partial)

- Component: l1-shared (issue 3914)
- Target: Linux x86-64 node 115, artifacts/node/115/hl-node, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
- Claim status: inventory and work list. It does not close the denominator and does not set total_function_windows.

## Method

build.py joins two inputs by function start address:

1. the live registry (tools/byte_progress.load_registry, offset-aligned node115 windows), and
2. RE-001-node115-function-owners/owners.tsv.gz, which gives every .eh_frame function an owner and the rule that decided it.

A function is in the inventory if the owner table names component:l1-shared or a live window registers it under l1-shared.
Each row gets one state. The owner table is a snapshot; moves made after it was built (see its moved-windows.tsv) show up
here as conflicts until it is regenerated. inventory.tsv and summary.json are the output at the commit in offline.log;
rerunning build.py on a later registry gives different numbers by design.

## Packet evidence (2026-12-19)

The owner table only accepts its own rules, so it leaves a window a registered-claim lead even when an ownership packet
has tied it to l1-shared. build.py now reads three such packets and records the reason in the packet_evidence column:

- RE-008-node115-consensus-owner-corrections/windows.tsv, rows whose new_component is l1-shared (field keys vks/hvs,
  qst/vts, q/i in the body; type paths l1::node_types::abci_block::ConsensusTxHash and others in .rodata);
- RE-001-node115-raw-signature-tracker-owner/writers.tsv (the name/hsc/i writers, tied to RawSignatureTracker fields);
- RE-001-i3914-l1-shared-residual-ownership/verdicts.tsv, owner l1-shared with grade own-location, field-names,
  named-string, value-constants, sole-caller-in-file, same-code-copy or prior-packet (file-bracket and tracker-run
  are address-proximity grades and are not used).
- the same verdicts with grade sole-caller-owned (anchor O: the function has exactly one referrer in .text and
  no relocated pointer to it). build.py accepts such a row only when that referrer is itself owner-table proved
  l1-shared, has evidence from one of the packets above, or is an automatic copy of a window that does; it
  repeats this until nothing changes, so a chain of helpers resolves. 29 functions (14,237 B) gain evidence this way
  (lower bound 460 -> 489 functions, open leads 138 -> 109).

An automatic copy (node115-xcopy-*, node115-dcopy-*) inherits the evidence of the window its label names as source.
A row whose owner-table class is not proved (a lead for l1-shared or for another owner) and that has such evidence
gets state packet-proved-compared or packet-proved-uncompared and counts in the lower bound. A proved owner elsewhere
always wins. A lead that the residual-ownership verdicts give to another owner (and that is not registered here) gets
state reviewed-owned-elsewhere and leaves the bounds. A registered-claim lead whose window a later review moved to another component (moved-windows.tsv) gets state
registered-claim-moved-out and leaves the first-party bounds.

## Result (2026-12-25)

| State | Functions | Bytes |
| --- | ---: | ---: |
| proved-compared: owner proved l1-shared, window registered | 240 | 627,684 |
| proved-uncompared: owner proved l1-shared, no window | 8 | 51,060 |
| packet-proved-compared: not proved by the owner table, an ownership packet ties it here, window registered | 268 | 197,130 |
| packet-proved-uncompared: same, no window | 0 | 0 |
| lead-compared: owner is a lead, window registered | 18 | 13,544 |
| owned-here-registered-elsewhere | 6 | 4,753 |
| registered-claim-moved-out (not counted) | 27 | 14,417 |
| reviewed-owned-elsewhere: residual-ownership verdict names another owner (not counted) | 38 | 27,071 |
| registered-here-owned-elsewhere (not counted) | 50 | 44,285 |
| registered-with-dependency-tag (not first-party credit) | 106 | 96,721 |

First-party bounds: lower 516 functions (875,874 B: owner proved, or packet-proved);
upper 540 functions (894,171 B: plus open leads); open leads 24 functions (18,297 B).

Packet evidence used: RE-008 type family UniqueKeyState 62 (48,255 B), RE-008 type family ValueState 53 (36,592 B), RawSignatureTracker writer 58 (35,073 B), residual-ownership prior-packet 22 (25,806 B), residual-ownership same-code-copy 4 (8,829 B), residual-ownership field-chain 11 (6,509 B), copies of RE-008 type family UniqueKeyState 5 (5,278 B), residual-ownership field-names 6 (4,740 B), residual-ownership sole-caller-owned 10 (4,738 B), residual-ownership callers-owned 5 (4,124 B), residual-ownership static-reader 3 (2,904 B), copies of RE-008 type family ValueState 4 (2,855 B), RE-008 type family HardQuorumPolicy 3 (2,262 B), residual-ownership named-string 6 (1,854 B), residual-ownership own-location 1 (1,811 B), RE-008 type family VoteTrackerItem 3 (1,719 B), residual-ownership private-callee 3 (1,568 B), RE-008 type family ConsensusTxHash 5 (1,471 B), RE-008 type family UserUsd 1 (335 B), residual-ownership sole-caller-in-file 1 (212 B), residual-ownership value-constants 1 (178 B), RE-008 type family NRounds 1 (17 B).

Refresh of 2026-12-25 (lane i3914): the residual-ownership eighth pass gives 62 of the 86 leads an owner: 39 l1-shared,
23 elsewhere. 0x14cf1d0 (no owner-table rule before) is tied here too. 18 of the 23 were registered l1-shared and move in the
registry in the same commit (RE-001-node115-function-owners, moved-windows.tsv). build.py accepts four new grades:
field-chain and static-reader directly; callers-owned only when every user is itself tied to l1-shared; private-callee
only when the other user of the callee is. Since the last refresh three proved functions (11,115 B) got windows from other
sessions, and 0x3f0ed80 is registered here while the owner table calls it a foundation lead. The previous bounds were
476 lower (839,437 B), 562 upper (910,850 B), 86 open (71,413 B).

That refresh was first run with a partly rebuilt owner table, because owners.tsv.gz was only a Git LFS pointer on the build
box. build.py now ran against the real file (SHA-256 equal to owners_table_sha256) on main b2975835b2. The bounds are the
same. The eight proved functions still without a window are the bodies that inline l1/src/bole/user_state.rs:239.

What changed since, all from windows registered by other packets: 0x38bc000 (2,705 B) and 0x5378220 (10,297 B) got windows;
0x430a340 (663 B, no owner-table rule) and 0x4e40990 (2,932 B, owner-table lead for foundation) are registered l1-shared and
are listed as registered-here-owned-elsewhere, not counted; 0x234ab40 (834 B) is registered with a dependency tag.

Refresh of 2026-12-24 (l1-shared-lead): the residual-ownership seventh pass gives the agent sweep owner selection
0x2a8ccc0 (1,653 B, the only lead-uncompared row; owner table rule inventory) to exchange: its caller is the exchange
block start and its filter closure queries clearinghouse and spot balances. It is now reviewed-owned-elsewhere and
leaves the upper bound (was 560 functions, 904,344 B; 87 open leads, 73,066 B). Another session has since matched
it (node115-due-users-collect-2a8ccc0, registered l1-shared); that window moves to exchange in the same commit
(RE-001-node115-function-owners, l1_shared_moves.py check_verdicts). The RawSignatureTracker add instance 0x368c5b0
(owner table proved l1-shared, raw_signature_tracker.rs:231; five sibling instances are l1-shared windows) was
registered as bridge and moves back to l1-shared (check_instances); it is now proved-compared. Other sessions
registered 0x28aa370, 0x28ab0a0 and 0x28abef0 (packet-proved-compared) and 0x4353610, 0x5373e40, 0x5374b70,
0x5375fa0 as l1-shared (registered-here-owned-elsewhere: owner table leads give them staking, abci and exchange,
and the residual tracker-run grade is not strong evidence). Bounds on main ff11645bf7 with both moves: lower 476
(839,437 B), upper 562 (910,850 B), open leads 86 (71,413 B).

The two serde_json serializers 0x2d22660 and 0x58de770, labelled SpotHyperliquidityRange, load exactly the field keys
of ReserveAccumulator (exchange in type-owners.tsv) and moved to exchange in the same commit
(RE-001-node115-function-owners, l1_shared_moves.py check_fields); they are now registered-claim-moved-out. Before
that move the bounds were 473 lower, 562 upper, 89 open leads (offline.log).

Refresh of 2026-12-23, evening (l1-shared-lead): the residual-ownership sixth pass grades the Hyperliquidity
struct serializers 0x2d1fb90, 0x38bd8a0 and 0x5188a60 field-names (they load spot_to_range and
ensure_order_bucket_guard), so they move from lead-compared to packet-proved-compared. Since the previous refresh
other sessions registered 0x421dc00 (L1 transaction hash) and 0x5afce10 (UserUsd writer, RE-008 family), both
packet-proved; 0x22055b0 and 0x23495e0 with a dependency tag; and 0x224c890, 0x4174db0 (rmp_serde sequence
writers of global-action votes, registered l1-shared without a dependency tag while the owner table says crate
rmp_serde) and 0x57c9430, 0x57c96c0 (signature tracker conflict lookups, owner table abci lead) as l1-shared, which
are registered-here-owned-elsewhere and not counted. The previous numbers (468 lower, 560 upper, 92 open leads)
are in offline.log.

Refresh of 2026-12-23 (l1-shared-lead): 30 rows that were uncompared (10 proved, 16 packet-proved, 4 lead) are
now registered by other sessions with a dependency tag (serde_json/rmp_serde/alloc instances of l1-shared types:
signature-tracker and Hyperliquidity JSON readers, map writers, collect helpers), so they leave first-party credit;
the 26 proved and packet-proved ones are the drop from 494 to 468. 17 new l1-shared registrations are owner-table leads or proved elsewhere
(registered-here-owned-elsewhere). Of those, 0x5afa7f0 and 0x5afadd0 (hash signature tracker add, Locations in
l1/src/abci/hash_signature_tracker.rs) were moved to abci in the same commit (RE-001-node115-function-owners
l1-shared-lead-moves.log). The 2026-12-22 numbers (494 lower, 590 upper, 96 open leads) are in offline.log.

On 2026-12-22 the residual-ownership fifth pass graded the 11 compared Debug formatters of
RE-007-node115-stream-e2-debug-byte-matches by the type name each loads: 5 (Decibps, Nonce; 1,474 B) are now
packet-proved-compared, and 6 (PriorityRate, OrderBuilderInfo, SubBuilder; 1,652 B) were moved in the registry to
node-runtime, orderbook and fees and are reviewed-owned-elsewhere. Other sessions changed five rows on main since
the last refresh: 0x47e7620 (3,026 B) is now registered (xcopy, proved-compared); 0x30051b0, 0x451de70, 0x5348cf0
and 0x5349140 are registered with a dependency tag. The 2026-12-19 numbers (489 lower, 598 upper, 109 open leads)
are in offline.log.

Refresh of 2026-12-22 (later run): the registry gained windows since the last refresh. Three rmp-serde decoders and
two serde_json decoders of RawSignatureTracker (0x17f5f80, 0x2f7b110, 0x47cbfd0, 0x3fe4f20, 0x40f88e0; 30,560 B),
proved l1-shared own-type, had been registered under foundation with the vendored-crates tag. They were moved to
l1-shared under the owners packet's dependency-tag rule (RE-001-node115-function-owners README and
l1-shared-lead-moves.log) and now count as proved-compared. Other changes from main: 0x3fe72a0 (MultiSigTracker
JSON decoder, 2,659 B) is registered here; 0x5b2f290 and 0x5b30f30 (285 B each) are registered under foundation
with rust-alloc; 0x3bcc840 (380 B) is registered under foundation; 0x421a680 and 0x535eac0 are new packet-proved
windows. The previous numbers (493 lower, 590 upper, 97 open leads) are in offline.log.

Also on 2026-12-19: the three Hyperliquidity visit_seq readers 0x1826cd0, 0x2fab5b0 and 0x47fea80 (proved
l1-shared own-type) had been put back under exchange by a family-b shard rewrite; they are registered l1-shared again
(RE-002-node115-serde-family-b offline.log) and now count as proved-compared. Since the morning run the AgentTracker
decoders 0x180fd00 and 0x1a59020 were registered by another session (node115-agent-seq84-*).

The 2026-12-18 numbers (257 proved, 629 upper, 372 open leads) are in offline.log.

A window with a dependency tag (rust-core, rust-alloc, vendored-crates and so on) now gets state
registered-with-dependency-tag before the owner comparison runs; earlier 19 such rows (8,139 B) were listed as
registered-here-owned-elsewhere. Neither state is counted, so the bounds did not change.

## Derive-string cross-check (2026-12-23)

derive_refs.py asks the reverse question: which functions load the serde derive expecting string
(struct T, tuple struct T, enum T and so on) of a type that type-owners.tsv gives to l1-shared? It finds the
48 such strings in the image, the .rela.dyn slots pointing at them, every rel32 field in .text that addresses one,
and keeps a hit only when an instruction of the containing function (owner-table extent, linear disassembly)
carries that rip-relative operand. 4 of 159 candidate functions are dropped by that check (coincidental byte
patterns, for example 0x1b7b65e inside a jmp in the RegisterTemplateArgs decoder 0x1b7b360). derive_refs.tsv lists
the 155 functions that remain; offline.log has the run.

- 130 are registered under l1-shared.
- 16 are unregistered. 15 are owner-table proved l1-shared and already in the proved-uncompared state above
  (AgentTracker 0x1ed1180 0x40b9cd0; Hyperliquidity 0x1a5d780 0x1eeb790 0x3090750 0x402f2f0 0x4a22f10;
  RawSignatureTracker 0x1e68620 0x1f48870 0x1f89dd0 0x3f80c30 0x3f82010 0x3f83c50 0x3f84de0 0x3f86a60).
  The RawSignatureTracker eight are allocated by address to other components' work lists; whoever registers them
  should tag them l1-shared. The sixteenth, 0x2fb79c0, loads MultiSigVecData, whose owner is split.
- 9 are registered under another component, all for the two types whose owner is not settled: ValidatorHardPolicy
  (basis layer: consensus 0x1efc350 0x4049cb0; foundation/vendored-crates 0x184f030 0x2fd5d00 0x4826980, and the
  rmp any_inner instances 0x1995520 0x327f3a0 0x4912500) and MultiSigVecData 0x31fe860 (basis split).

So no window of a settled l1-shared type is registered under another component. The same run checks the
converse: none of the 534 registered l1-shared windows (no dependency tag) loads one of the 1,356 derive strings of
a type that type-owners.tsv gives to any owner other than l1-shared (foreign_check in offline.log). The check reads only derive
strings: it says nothing about functions of l1-shared types that load no such string (serializers, helpers).

## What this does not show

- It does not prove the inventory is complete: functions the owner table gives to unknown (no rule) are outside it.
- The conflict rows are a review list, not verdicts. Each needs its own evidence before a move.

## Reproduce

```sh
python3 research/work-items/RE-001-i3914-l1-shared-denominator/build.py --write
python3 research/work-items/RE-001-i3914-l1-shared-denominator/derive_refs.py --write
python3 tools/run_tests.py --only tests/test_l1_shared_i3914_denominator_115.py
```
