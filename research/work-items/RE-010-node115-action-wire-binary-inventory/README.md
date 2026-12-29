# RE-010: the action-wire function list, decided from the binary (issue 3912)

- Component: `action-wire`. No gate changes; the identity gate stays false. Part of #3912.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run.
- Question: which functions of #115 are action-wire, without taking the registry as the answer?
- Reason: the [independent review of the fees gate](../RE-004-node115-fees-independent-review/README.md) found functions that a count
  derived from the registry could not see. The [older action-wire count](../RE-010-node115-action-wire-function-inventory/README.md)
  has the same weakness.
- The inventory derives ownership independently of code matches. The register changes below have separate evidence.

## HIP3 deployment identifiers, #3912

[Ten name readers](../RE-010-i3912-hip3-deploy-names-115/) resolve
18 perpDeploy ordinals. All 19,132 bytes and ten frame records match.
The signed-body comparison covers 842 inputs including the nonzero
margin table ID rule. The inventory counts 6,246 matches in 6,253
functions. Seven bodies covering 138,596 bytes remain open.

## SetBole reserve rate curve, #3912

[23 RawRateCurve functions](../RE-010-i3912-raw-rate-curve-115/)
belong to the optional y field. They include 21 existing exchange
matches and two newly placed 437-byte JSON readers. Their two visitors
have different extents. Both have separate compiler records. The
inventory counts 6,236 matches in 6,243 functions. Seven bodies covering
138,596 bytes remain open.

## Vote and HIP3 key readers, #3912

[63 readers](../RE-010-i3912-vote-deploy-key-readers-115/) now have
typed anchors in action-wire. The replay checks 11 ordered arrays of
names, 1,182 jump slots and 10,756 key inputs. These previously placed
readers cover 14,743 bytes. The inventory counts 6,213 matches in 6,220
functions. Seven bodies covering 138,596 bytes remain open.

## Vote and deployment selectors, #3912

[63 selectors](../RE-010-i3912-vote-deploy-selectors-115/) move from
vendored crates to action-wire. Type references separate six buffered
D and E readers while two JSON bodies serve both gas auction changes.
All 40,911 placed bytes and 63 unwind records compare equal.
The inventory counts 6,150 matches in 6,157 functions. Seven bodies
covering 138,596 bytes remain open.

## Five nested action enums, #3912

[29 selectors](../RE-010-i3912-five-action-selectors-115/) move from
vendored crates to action-wire. The ordered arrays identify the template
role, contract finalization, USDC routing, address encoding and retracement
readers. All 24,567 placed bytes and 29 unwind records compare equal.
Three JSON routing conflicts with Bridge2 remain outside the count.
The inventory counts 6,087 matches in 6,094 functions. Seven bodies
covering 138,596 bytes remain open.

## TWAP and trailing stop selectors, #3912

[Sixteen selector bodies](../RE-010-i3912-order-setting-selectors-115/)
move from vendored crates into action-wire. Ten buffered paths and
eight JSON calls identify 16 distinct functions, including two shared
JSON selectors. All 10,322 bytes compare equal after placement, with
exact unwind records. The inventory counts 6,058 matches in 6,065
functions. Seven bodies covering 138,596 bytes remain open.

## JSON settings in VoteGlobalAction, #3912

[Both 805-byte readers](../RE-010-i3912-json-settings-805-115/)
now compare equal after placement with exact unwind records.
The inventory counts 6,042 matches in 6,049 functions. Seven bodies
(138,596 bytes) remain open. No gate changes.

## Perpetual asset registration, #3912

[The two requests](../RE-010-i3912-perp-registration-115/) account
for 53 R1 moves. Ten buffered readers now match after placement.
The other 43 already matched across assets and dex-registry. The
inventory counts 6,040 placed bodies among 6,049 functions. Nine
(140,206 bytes) remain unmatched. A separate node-runtime registration
at 0x38d9c60 leaves 251 undecided outside the count, 43 without windows.
No gate changes.

## Deposits, spot dusting and validator rebalancing, #3912

[Seventeen R1 readers](../RE-010-i3912-deposit-dusting-rebalance-115/)
follow the wei field of CDepositAction2, the toggleSpotDusting variant
of SpotUserAction and the five fields of ValidatorL1VoteAction::E.
All 3,654 bytes were already placed under assets and staking.

The inventory counts 5,996 functions with 5,987 placed. Nine bodies
(140,206 bytes) remain unmatched. The enlarged range adds 0x299f1c0
as a candidate between anchors. It lacks a type name and a counted
caller. The 252 undecided entries outside the count include 44 without
windows. No gate changes.

## Spot deployment and profile updates, #3912

[Eleven R1 probable readers](../RE-010-i3912-spot-profile-keys-115/)
recognize the sixteen SpotDeployAction variants or the seven fields of
CValidatorAction::changeProfile. The 12,550 bytes were already placed
under assets and staking. These moves resolve eleven undecided entries.

The inventory counts 5,979 functions with 5,970 placed. Nine bodies
(140,206 bytes) remain unmatched. There are 268 undecided entries
outside the count, including 43 without windows. No gate changes.

## Validator and signer dispatch, #3912

[Fourteen R1 probable dispatchers](../RE-010-i3912-validator-signer-parents-115/)
use the validator and signer variant tables. All 10,844 bytes match after
placement. Two windows already matched under Foundation, and twelve had
open fields. Both JSON reader forms reproduce the same four bodies.
The inventory counts 5,968 functions with 5,959 placed. Nine bodies
(140,206 bytes) remain unmatched. The 279 undecided entries outside
the count include 43 without windows. No gate changes.

## Validator and signer selectors, #3912

[Thirteen R1 probable readers](../RE-010-i3912-validator-signer-selectors-115/)
use the complete variant tables for CValidatorAction and CSignerAction.
Their 4,603 bytes were already placed under staking. The transfer resolves
13 undecided entries and adds no matched bytes to the whole node.

The inventory counts 5,954 functions, 5,945 placed. Nine bodies
(140,206 bytes) remain unmatched. The 279 undecided entries outside the
count include 43 without windows. The identity gate remains open.

## List, item and two vote readers, #3912

[Four more readers](../RE-010-i3912-four-action-readers-115/) resolve the
remaining holds on the three types below. The sub-deployer list at
0x38a0bb0 passes the type name and field table directly to 0x404a470.
The buffered vault and direct restart readers reference the full type
and field set. The four R1 probable decisions add 12,188 placed bytes.

The inventory counts 5,941 functions with 5,932 placed matches. Nine
bodies (140,206 bytes) remain unmatched. The 292 undecided entries
include 43 without windows. No acceptance gate changes.

## Buffered sub-deployer and vote inputs, #3912

[The eighteen typed readers](../RE-010-i3912-nested-action-readers-115/)
resolve earlier holds on ten SetSubDeployerInput, three
VoteGlobalVaultModification and five GossipPriorityGasAuctionChange
readers. The [owner decisions](../RE-001-node115-ownership-rules/answers.tsv)
agree on R1 probable for each. With the holds removed, the type rule
identifies all eighteen from #115. The placed records add 63,423 bytes.
The registry preserves the normalized candidates. The owner ledger also
records the four earlier moves from the JSON dispatch comparison below.

The inventory counts 5,937 functions, 5,928 placed matches, nine missing
(140,206 bytes), and 292 undecided outside that count, including 43
without a window. No change to acceptance gates.

## Global vote JSON dispatch, #3912

[Two dispatchers and their settings readers](../RE-010-i3912-vote-json-dispatch-115/)
account for 14,902 bytes across four R1 anchors. Both dispatchers had
normalized matches under Foundation's vendored crates. The new records
place all fields. The shorter settings readers had raw matches under
Foundation with uncertain type labels. Typed calls at kkk and mmm
resolve their roles. The existing counted entry 0x2bc69c0 moves from
kept:open to kept:neighbour as a consequence of those anchors.

The inventory now counts 5,919 functions with 5,910 placed matches.
Nine bodies (140,206 bytes) remain unmatched. Of 292 undecided
functions, 43 have no window. The identity gate stays open.

## Order settings readers, #3912

The [four branches for both settings](../RE-010-i3912-order-setting-votes-115/)
and the [type names at the corresponding MessagePack arms](../RE-001-i3914-tracker-modes-115/)
resolve 0x46af290 and 0x46b79c0 as action-wire under R1, probable.
Both JSON bodies remain unmatched. This adds 1,610 bytes to the denominator.
The inventory has 5,915 functions, 5,906 placed matches and nine missing
(140,206 bytes). Of 294 undecided functions, 43 have no window. No registry
moves or gate changes.

## SetBole pretty JSON, #3912

[The 18 DD branches](../RE-010-i3912-set-bole-pretty-115/) identify
0x46b68e0. The object matches 2,291 of 2,683 bytes before placement,
all 2,267 fixed bytes, and the full body after resolving 104 fields.
The unwind record and jump table agree. RawVec reserve differs and
receives no credit. The inventory counts 5,906 placed matches in
5,913 functions. Seven bodies (138,596 bytes) are missing. Of 296
undecided functions, 45 lack a window. No gate changes.

## Pretty JSON for a TT setting, #3912

[Two writers with the same five keys and offsets](../RE-010-i3912-oracle-pretty-115/)
tie 0x46b4230 to UnvalidatedReferenceOracleConfigChange. This adds 899
bytes to both sides of the comparison, with 795 fixed bytes, 26 resolved
fields and an equal unwind record. The six newly listed dependencies
are callers and helpers of this writer. The inventory has 5,912 functions,
5,905 equal after placement, seven missing (138,596 bytes) and 297
undecided, 46 of those without a window. No gate changes.

## HIP-3 and transfer receivers for #3912

The [annotation and transfer traces](../RE-010-i3912-exchange-receivers-115/)
resolve the six remaining candidates from the Exchange review. Three
HIP-3 dispatchers write through PerpDexs in the layout used by the
corresponding Exchange writer. Three other bodies pass the same pointer
through two direct calls to the initial USDC balance comparison. Apply
R4 probable to these 85,545 bytes. No registry moves or gate changes.
The inventory now leaves 298 undecided (316,988 bytes), including 47
without a window (171,818 bytes). The 5,911 counted, 5,904 equal after
placement and seven unmatched remain unchanged.

## Exchange fields behind four global vote calls for #3912

[Receiver data flow and replay](../RE-010-i3912-exchange-receivers-115/)
check three copies each of four methods. They use the initial USDC
balance or the Books fields beyond Locus, with the same layout shift
as the two Exchange writers. Apply R4 probable to the eleven undecided
entries. The twelfth, 0x55c86c0, already has a window outside this list.
The inventory now leaves 304 undecided, including 53 without a window.
The 5,911 counted functions, 5,904 equal bodies after placement, seven
missing bodies and all gates are unchanged. No registry move.

## Vote price map validator at 0x46c73f0 for #3912

The [writer and executor paths](../RE-010-i3912-vote-oracle-maps-115/)
connect iii and ppp to a single owned payload validator. The three
executors pass the map at vote +8 by value and the main clearinghouse
as lookup context. It checks the action count and text lengths, consumes
the names and optional price strings and returns an index-to-optional-price
map. The only perp_meta.rs Location is on an index panic inside that
conversion. The [separate merge](../RE-010-node115-vote-asset-limit-changes/)
receives the destination map only after a successful return.

Classify the input conversion under action-wire with probable confidence
on the same basis as ww and xx. This is an inference about the action
boundary, with no native symbol or registry move. The [replay](offline.log)
counts 5,911 functions covering 9,173,760 bytes. The [validator rebuild](../RE-010-i3912-oracle-map-validator-115/)
matches the 2,746 fixed bytes, 40 placed fields and unwind record.
There are now 5,904 matches including placement. The [seven missing
bodies](to-match.tsv) total 138,596 bytes. Of 315 undecided functions, 64 lack a window. No gate changes.

## FundingTracker receiver reached by vote n for #3912

The [vote replay](../RE-010-i3912-global-hl-only-perps-115/) identifies
the receiver of 0x44d8a10 as the FundingTracker at PerpDex +0x18. All
three executors pass that pointer. The helper mutates the set at +0x150
in the receiver, confirmed as hl_only_perps by the [named writer](../RE-007-i3920-perpdex-constructor/).
The earlier R7 decision lacked that receiver evidence. The [settled
holder chain](../RE-001-node115-function-owners/slice1-type-settlements.tsv)
gives FundingTracker to risk. Apply R4 with probable confidence. The
symbol name remains unknown. No registry change or body credit.

This removes one undecided body of 1,607 bytes. Of 316 remaining
decisions, 65 lack a window. The 5,910 counted functions, seven unmatched
bodies and all gates are unchanged. The inventory replay is byte-identical
to the preceding log.

## TT wire setting validation at 4e06c9d011a for #3912

The [layout check](../RE-010-i3912-global-reference-oracle-115/paths.py)
compares the named writer 0x28e1150 with the input reads at 0x46c83b0.
The writer passes UnvalidatedReferenceOracleConfigChange and all five
keys. Offsets in bytes are m 42, n 0, r 16, k 40 and c 41. The conversion
reads that entire 48-byte record including the owned text representation,
checks n and r and passes the three remaining fields through. Its output
after the result tag is a different 40-byte record with an optional
double. The [consumer](../RE-010-node115-vote-reference-oracle-changes/)
belongs to risk.

The input type is a [vote payload](../RE-001-node115-function-owners/slice1-type-settlements.tsv).
Under [R1 and R4](../RE-001-node115-ownership-rules/rules.md), attribute
the validation to action-wire with probable confidence. The symbol and
method name remain unknown. The older R7 entry in effects.tsv lacked
the field comparison. The three callers alone would be insufficient.
The [nine conversion sites](../RE-010-i3912-global-reference-oracle-115/)
all operate on TT. No registry owner is changed.

The [replay](offline.log) now counts **5,910 functions** covering
9,170,854 bytes. 5,903 remain equal after placement. Including this
701-byte function brings [unmatched bodies](to-match.tsv) to seven
covering 138,596 bytes. 317 decisions remain open, 66 without a window.
No progress gate changes. Earlier results follow.

## Buffered JSON order IDs for #3912

The [JSON OidOrCloid comparison](../RE-010-i3912-oid-or-cloid-json-115/README.md)
resolves the shared reader at 0x421ad40. The current list counts **5,909
functions** covering **9,170,153 bytes**. There are 5,903 equal bodies
after placement, including this one with 16 displacements supplied by #115.
The [six missing bodies](to-match.tsv) still cover 137,895 bytes. The two map visitors at
0x5970900 and 0x5973d20 are now registered to foundation at c3254860c4a.
Of 318 undecided functions, 67 lack a window. No owner moves or gate changes.
The sections below retain the previous counts.

## Token flag validators at 1975fae88d4 for #3912

The [previous list](action-wire.tsv) counted **5,908 functions** covering
9,169,626 bytes. Of these, 5,902 have equal bytes after the placements
described below. The [six unmatched functions](to-match.tsv) cover
137,895 bytes. The identity gate remains open.

The [token flag paths](../RE-010-i3912-token-flags-115/README.md) show
that 0x28faf90, 0x53c3830 and 0x53c3c00 each validate ww and xx in one
global vote executor. The previous caller scan found only that executor
for each helper. All three executors hold the vote_global.rs Location.
These checks take the vote payload and enforce the action limits before
calling the distinct asset setters. Each 963-byte validator is now an
[anchor](tool/anchors.tsv). This ownership inference adds 2,889 unmatched
bytes and no registered windows. No owner moves. Of the 321 remaining
undecided functions, 70 lack a window. The [replay](offline.log) counts
3,088 functions even with an empty registry. The following sections
retain earlier measurements.

## DelayedAction placement at 34fbc31e583c for #3912

The previous inventory counted **5,905 functions**. The
5,902 raw-equal bodies include the previously undecided
[DelayedAction writer](../RE-010-i3912-delayed-action-3bee640-115/README.md)
at 0x3bee640 with 26 checked #115 displacements, and the two [reader placements](../RE-010-i3912-buffered-reader-placement-115/README.md)
whose 114 displacements use #115 destinations. The counted MultiSigPayload
reader at 0x20f00b0 now has a body. The previously undecided OidOrCloid
reader at 0x421af50 is counted following its MessagePack rebuild.
Three [vote_global functions](to-match.tsv) remain unmatched, totaling
135,006 bytes. Another 324 rows remain undecided, including 73 without
a window. This list is provisional. The identity gate remains open.

## Earlier comparison for #3912

The preceding table had **5,903 counted functions, 5,899 raw-equal and four without a matching body** (139,576 bytes).
The [indented Order writer](../RE-010-i3912-order-pretty-115/README.md) at 0x2893980 moved from undecided to counted.
The unlinked object agrees on all 661 fixed bytes. Its 25 operand destinations are taken from #115.
This refresh also picks up the registry transfer of 0x2d2fa80 and 0x2d301b0 to orderbook. Neither is counted.
The change from 5,919 includes [the agreed vaults moves](../RE-001-node115-function-owners/agreed-vaults-moves.tsv) at accefaa7813.
Nineteen counted VaultSpotMode functions left the list and two child vault writers joined it. No owner is changed by this refresh.
The [JSON GasAuctionChange reader](../RE-010-i3912-gas-auction-json-115/README.md) at 0x46c6460 now matches after filling 20
displacements from #115. Four helpers differ in size in that build. The list remains provisional and the identity gate remains open.
The following sections retain the earlier measurements.

## After the owner moves

[RE-001-node115-four-list-owner-moves](../RE-001-node115-four-list-owner-moves/README.md) moved the registry rows of this list to their owners.
The tables and the offline log of this packet are recomputed after it: **5,919 functions**, 5,914 raw-equal, 0 equal outside relocation fields
(compare states recomputed after c9c8c7b9dc, which filled the last 239 with destinations read from #115; for 149 of them the compiled texts still
name other enum variants than #115, see RE-010-i3912-action-wire-named-variants-relocations-final when it is on main). Types that belong to action-wire by the holder rule (`NewPriorityRateDelayParams` and others) came in, 22 rows that share a type with a five-component owner wait in [rulings.tsv](rulings.tsv), and `ActionDelayer` went to exchange.
The sections below describe the first version of the list; where they say that rows still carry an old owner, that is done.

## Result

| | Functions | Bytes |
| --- | ---: | ---: |
| Counted as action-wire | **5,885** | 9,097,883 |
| of these raw-equal | 1,339 | |
| equal outside relocation fields | 4,540 | |
| without any window | 6 | 151,337 |

`research/progress.json` had 4,650 functions, 1,126 raw-equal and 3,522 equal outside fields. Raw-equal is the compare state of
`tools/byte_progress.py` on the registry of main bd2f3a848b (2026-12-25); this packet did not produce it, and it does not say how operands were made.

Functions that still have no matching body, largest first ([to-match.tsv](to-match.tsv)):

| Start | Bytes | Why it is action-wire |
| --- | ---: | --- |
| `0x28cd7a0`, `0x538cd30`, `0x5397b50` | 45,860, 44,573, 44,573 | the only three functions that hold the Location l1/src/action/vote_global.rs:1504. Their other first-party Locations sit in small accessors that 61 or more functions inline |
| `0x4e11020` | 11,018 | passes the names of 89 action types |
| `0x20f00b0` | 4,570 | its derive text names `MultiSigPayload` |
| `0x46c6460` | 743 | passes only the type name `GasAuctionChangeParams` |

The older count held one of these six. The 4,540 functions that are equal only outside fields are in
[equal-outside-fields.tsv](equal-outside-fields.tsv), largest first.

## Where the higher total comes from

4,651 counted functions are registered to action-wire without a dependency tag. The other 1,234:

| Registry owner | Functions | Bytes |
| --- | ---: | ---: |
| foundation/vendored-crates | 712 | 2,853,153 |
| action-wire/vendored-crates | 258 | 1,091,189 |
| risk | 69 | 19,490 |
| orderbook | 42 | 10,513 |
| staking | 25 | 13,022 |
| assets | 21 | 5,314 |
| bridge | 20 | 6,794 |
| evm | 15 | 4,638 |
| foundation | 14 | 57,754 |
| consensus | 12 | 21,994 |
| abci | 11 | 50,149 |
| dex-registry | 10 | 2,415 |
| fees | 10 | 2,784 |
| exchange | 9 | 16,377 |
| no window | 6 | 151,337 |

- **Tagged vendored-crates (970):** serde, rmp and serde_json generics compiled for an action type. They hold the derive text of that type, or in a few cases its bare name.
  [RE-001 function owners](../RE-001-node115-function-owners/README.md) gives such code to the owner of the type, without a tag.
- **First-party windows of other components (258):** mostly field visitors under a guessed owner. The nearest callers that name a type are only
  decoders of an action, and the names they compare are the fields of that action. An earlier packet moved 172 windows here by the
  same kind of evidence ([owned inventory](../RE-010-node115-action-wire-owned-inventory/README.md)).

**These 1,228 registered functions still carry their old owner.** Until the registry rows move, the 258 first-party ones are counted in two components.
[owner-moves.tsv](owner-moves.tsv) lists them, with three rows registered here (`0x2773d50`, `0x36cd510`, `0x51adcb0`, 25 bytes each)
that name `ActionTracker`, which only `ValidatorL1VoteTracker` (staking) holds. Those three stay counted here until they move.

## How each function was decided

`basis` in [action-wire.tsv](action-wire.tsv), strongest first:

| Basis | Functions | Bytes | Meaning |
| --- | ---: | ---: | --- |
| location | 15 | 147,163 | a panic Location of l1/src/action, and no Location that belongs to another component |
| type | 1,872 | 5,472,533 | loads the derive text of an action type ("struct X with n elements") |
| anchor | 9 | 70,735 | job shown by an earlier packet ([tool/anchors.tsv](tool/anchors.tsv)) |
| type-name | 644 | 954,858 | passes the bare name of an action type and of no other type, or the same names as such a function |
| visitor | 229 | 71,009 | compares the field or variant names of an action type; reached only from its decoders |
| kept: binary | 2,110 | 1,661,867 | registered here, and a weaker rule links it to an action type |
| kept: landed match | 373 | 397,146 | registered here; only its match names an action type |
| kept: neighbour | 364 | 196,155 | registered here; one call away from the rows above, or linked by a chain of such calls |
| kept: open | 214 | 102,429 | registered here; no evidence found |
| kept: points elsewhere | 55 | 23,988 | registered here; its only type-naming callers belong to one other component |

`location`, `type` and `type-name` are observations about the binary; that the named type is action-wire comes from the landed type table of
RE-001. `visitor` is an inference from names and callers. The `kept` rows are registered here on main, and no landed packet says otherwise:

- `binary`: a rule finds a link, for example it names an action type beside another type.
- `landed match`: only the label of its registered match names an action type. That repeats the registry.
- `neighbour`: calls, or is called by, a function with evidence. A lead, not an owner.
- `open` and `points elsewhere`: no evidence for action-wire. The latter are reached only from decoders of one other component.

Rules that keep functions out:

- 12 types are owned here only because #115 decodes them only inside action types (`types_by_containment` in [summary.json](summary.json)). A type that
  the table gives to another component stays there, even when the table calls it `split`: `UnvalidatedTemplateRole` (exchange) for example.
- Visitors of `L1Map` and other containers that name an action type stay with foundation.
- A function without a window that a counted function calls is in the table. It is counted only on its own evidence, never because of its callers.

## Open

[undecided.tsv](undecided.tsv) has 680 rows, largest first, each with what would decide it:

- 269 counted rows (`kept: open`, `kept: points elsewhere`).
- 411 functions that are not counted. 132 of them (411,634 bytes) have no window. For 32 of these (49,205 bytes) every caller is
  counted; the largest are `0x369be70`, `0x46c73f0` and the helpers of the three vote_global bodies. Most likely they are ours or inlined
  accessors of `spot_meta` and `clearinghouses`; nothing in them says which.
- `0x5397b50` and the other two vote_global bodies cannot be closed without those helpers, whoever owns them.

The true total can therefore still move in both directions.

## Files and commands

| File | Content |
| --- | --- |
| [action-wire.tsv](action-wire.tsv) | extent, decision, counted, basis, evidence, what would decide it, registry owner, tag, id, compare state |
| [to-match.tsv](to-match.tsv), [equal-outside-fields.tsv](equal-outside-fields.tsv), [undecided.tsv](undecided.tsv), [owner-moves.tsv](owner-moves.tsv), [summary.json](summary.json) | derived from the table |
| [registry-snapshot.tsv](registry-snapshot.tsv) | action type in the label of each registered match, and registered callees outside the table, so the check does not depend on today's registry |
| [tool/](tool/) | decoder, call graph and candidate rules, copied from the inventory tool shared by four components; they never open the registry |
| [inventory.py](inventory.py), [checks.py](checks.py) | decisions and checks |
| [apply.py](apply.py) | the landing edits: three counters and two evidence entries, and two older tests that now compare with this count |

```sh
python3 -B research/work-items/RE-010-node115-action-wire-binary-inventory/inventory.py --check   # needs capstone; first run about a minute
python3 -B research/work-items/RE-010-node115-action-wire-binary-inventory/inventory.py --drift   # what moved in the registry since
python3 -B -m unittest tests.test_action_wire_binary_inventory_115
```

[offline.log](offline.log) is the output of `--check`: all extents against a second .eh_frame reader, all tables recomputed, the list decided
again with an empty registry (3,085 functions are still counted), and five corruption controls (missing Locations, missing derive text,
changed type owner, added foreign caller, changed size).

## Limits

- Calls through registers and vtables are not followed, except pointer slots that a function names. Functions without an
  .eh_frame record are not seen.
- The type table of RE-001 decides who owns a type. An error there moves every function of that type.
- The rules were not tested against ground truth; there is none. The evidence lines of sixteen random `type-name` and `visitor` rows were read by hand, not their code.
- The older packet can be refreshed from the registry (last done in 7208493c96). Such a refresh must not write its total to
  `research/progress.json` again; three tests fail if it does.
