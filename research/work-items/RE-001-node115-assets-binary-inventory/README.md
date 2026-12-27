# RE-001 #3908: function list of assets, decided from the binary

- Component: `assets`. No gate changes. Nothing is matched here.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends. The binary is read as data and never run.
- Question: which functions make up assets, if the list is not taken from the registry, and what does the identity bar of
  [RE-015 constants](../RE-015-node115-constants-denominator/README.md) still miss for them?
- Version of 2026-12-26. It follows the [ownership rules](../RE-001-node115-ownership-rules/rules.md) and an independent review of the first
  version, which counted 857 functions (900,038 B). The second version (c1630b0483) corrected it; this one adds the last
  answers of the rules, the functions that work on a state of another component ([state.tsv](state.tsv)), 13 owner moves and the [data packet](../RE-004-node115-assets-data-objects/README.md).

## Result

| | Functions | Bytes |
| --- | ---: | ---: |
| **Owned** | **793** | **792,607** |
| strong: the body shows a type, a whole key or variant set, or a line that does not travel | 668 | 725,003 |
| probable | 125 | 67,604 |
| owned, raw-equal window | 659 | 705,618 |
| owned, equal outside relocation fields | 133 | 84,173 |
| **owned, no window or one that does not match** ([open.tsv](open.tsv)) | **1** | **2,816** |
| owned, registered under another component | 276 | 136,353 |
| **Undecided and not counted** ([weak.tsv](weak.tsv)) | **406** | **818,621** |
| of these, with a window under assets | 267 | 204,534 |
| of these, without a window | 139 | 614,087 |

A function is owned only by evidence in its body or a published ruling. "Registered under assets" is no evidence: 267 windows of assets show nothing that decides, and are not
counted here. (The [vaults list](../RE-001-node115-vaults-binary-inventory/README.md) counts such rows as weak.) They keep their owner on main.

Open functions: `0x38d9ee0` (2,816 B, no window).
Every undecided window of assets matches.

[inventory.tsv](inventory.tsv) gives decision, rule, strength and evidence for all 4,454 functions examined.

| What the decision rests on (column `how`) | Rule | Functions | Bytes |
| --- | --- | ---: | ---: |
| `derive-text`: text of a serde derive names a type of assets | R1 | 190 | 514,736 |
| `field-names`: the names of a whole field or variant set | R1 | 157 | 88,549 |
| `expecting`: the vtable of a visitor whose text names the type | R1 | 104 | 73,044 |
| `quantity-text`, `private-quantity`, `type-name`: debug text or newtype name of a quantity | R1 | 178 | 25,878 |
| `letter-keys`: keys of one or two letters, stored or compared byte by byte ([keys.tsv](keys.tsv)) | R1 | 24 | 10,498 |
| `by-hand`: [decisions.tsv](decisions.tsv), each with conditions that are tested in the binary | R1 | 35 | 12,118 |
| `receiver`: works on one SpotMeta or PerpMeta and no other state | R4 | 46 | 17,935 |
| `state`: works on SpotMeta, which a proved caller hands to it out of Exchange or SpotClearinghouse | R4 | 8 | 2,851 |
| `own-line`: only lines of assets that stay at home | R5a | 13 | 7,885 |
| `rules`: answer of effects.tsv or answers-round-3.tsv | R1, P, R4, R5a | 38 | 39,113 |

## What the review found, and the cause of each miss

| Miss in the first version | Cause in the script | Now |
| --- | --- | --- |
| 21 field visitors of SpotMeta, TokenInfo, PerpMeta, TokenGenesis, PerpAssetInfo, Aqav2TokenInfo called library | the vendored-crates tag on main was looked at before the names in the body | owned (R1); names come first |
| three JSON writers of Aqav2DayHistory, visitors and writers of TokenSpec, EvmContract, UserBalance and others with short keys | [scan.py](scan.py) kept no name of one letter and missed the operands of instructions with a 0x66 prefix | scan.py reads both; keys.tsv and [bodykeys.py](bodykeys.py) test stored and compared keys, also those compared as 16-bit words |
| 20 one-key writers of SpotMeta and Aqav2TokenInfo missing, 49 others counted | a key alone was taken as proof in some places | all are `foundation/vendored-crates` (R2) |
| 20 functions of OutcomeTracker, its row and a drop glue counted | "only reached from assets" was asked before the type table | exchange, `foundation/rust-core` or library; callers are a lead only (R6) |
| `0x46decb0` out while its siblings `0x449bbc0`, `0x46e0fe0` were in | callers decided two of them | all three undecided: callers decide nothing |
| `0x421b2e0` out while `0x3c49700`, which does the same, was in | the argument was not looked at | both owned (R4), [receiver.py](receiver.py) |
| `0x292a0c0`, `0x292a7c0`, `0x3c41b70` and five functions with only owned callers | place and callers | undecided: only lines that travel, no proved receiver |
| 32 functions owned by position, 21 by a closure, 43 by callers | place and callers counted | leads only; 2 rows remain through a published ruling (P) |
| visitors and writers of MarginMode, GrowthMode, QuoteTokenStatus and Side under risk, exchange, action-wire, orderbook or library | the variant sets were not in the script | owned (R1); the review gave the two readers of MarginMode to risk, the published type table gives the type to assets |
| bodies of RegisterAssetRequest, RegisterAssetRequest2 and AssetWire | the type table names assets | action-wire, probable, as decided between the two sessions on 2026-12-25 |
| bodies of UserTokenState and Boms | the same | fees, probable: only FeeTracker and StakeDiscount hold Boms; agreed between the two sessions |
| four writers of SideMap (`0x46e05d0` `0x46e0840` `0x50ebe40` `0x50ec110`) under action-wire | the outer type was not looked for | owned (R1), agreed between the two sessions |
| different answers for equal bodies | each address decided alone | equal bodies (code, callees, keys, types, lines) get the strongest answer |

R4 needs a proof, not a guess: receiver.py follows the argument registers, and takes a function only if one of them is read at the offsets with which the index line of SpotMeta or
PerpMeta is inlined (or handed to a proved method), and no other pointer argument is read as a state. This accepts 46 functions; the review counted 71 candidates by argument alone.

[state.py](state.py) goes the other way and follows the large states down. [state.tsv](state.tsv) names 317 arguments that are Exchange (or Locus, its first field), SpotClearinghouse, Clearinghouse or SpotMeta,
each with the one thing that shows it: an own line of the module plus offsets that only this type reaches, a proved caller that hands the pointer or a field of it on, a proved callee, or far offsets that
proved methods use too. `inventory.py --check` tests every row in the binary again and refuses a circle. Where such an argument is the first after the result, it decides (R4 stands before a line that is inlined):
171 functions go to exchange and 28 to risk. The layouts: SpotClearinghouse is Exchange+0x80, SpotMeta is SpotClearinghouse+0x10, and in the second compiled layout of
Exchange everything from 0x7c0 on stands 0xb70 bytes later. Three dispatchers (`0x2c47660` `0x55aca20` `0x55b2720`) hide their reads behind a jump table; decisions.tsv names the callees that show the state.

[differences.tsv](differences.tsv) lists all 126 functions on which this table and the tables of the rules differ, with the evidence of this table. 113 of them are owned here and
weak or absent there: receivers, short keys and variant sets that the rules table did not read.

## Moves

[moved.tsv](moved.tsv): 13 windows that this packet gave to the owner that a strong or probable row proves, 12 (11,126 B) into assets and
1 (281 B) out of it. Only owner, dependency tag and label changed, each move stands in `moved-windows.tsv` of
[RE-001-node115-function-owners](../RE-001-node115-function-owners/README.md) too, and [assets_moves.py](assets_moves.py) undoes them for packets that recompute an older state.

[moves.tsv](moves.tsv) lists the owner changes that are still to be made: 545 (430,521 B) of scope `peer`, which need the yes of the session that owns the other side; 0 of scope `now`. A weak row never changes an owner.

## The other parts of the identity bar

[measure.py](measure.py) finds every branch and every rip-relative operand of the 793 functions again; [operands.py](operands.py) joins them with the
[operand audit](../RE-001-node115-five-operand-audit/README.md). The numbers are in [measure.json](measure.json) and [operands.json](operands.json).

| Part | Count | Open |
| --- | ---: | --- |
| Unwind records ([unwind.tsv](unwind.tsv)) | 793 | 3 without a verdict: `0x38d9ee0` `0x421b2e0` `0x529f210`. 10 equal except for the padding at the end |
| `.rodata` addresses ([data.tsv](data.tsv)) | 827 | 1 in no registered data window |
| `.data.rel.ro` addresses | 325 | 7 in none: tables of pointers only, each slot checked by the data packet; they have no comparable byte |
| `.data` addresses | 6 | none |
| Functions called or jumped to ([calls.tsv](calls.tsv)) | 1,621 | 2 without a matching window: `0x298d2f0` `0x469f430`. [targets.tsv](targets.tsv) says who owns them: 0 assets, 1 library, 1 undecided |
| Functions only taken by address | 12 | none |
| Calls and jumps through a register or a table | 439 | no static target; not resolved |
| Contents behind data operands ([operands.tsv](operands.tsv)) | 4,810 fields | 3,887 in 592 functions: 4 differ, 24 have only a placeholder, 3,393 were never recorded, 466 are in functions that the audit does not cover |

A data window that holds an address says nothing about the comparison of one reference. That is the last row. There, only a compared content counts as done.
The numbers of that row are those of the operand audit. The builds were captured later: [RE-001-node115-assets-operand-content](../RE-001-node115-assets-operand-content/README.md) compares
the data, call and GOT operands of 784 functions, and 3,252 of the 3,393 fields that were never recorded are equal there.

## Limits

- A function without a type, key, line or proved receiver cannot be given to a component by its body. The 406 undecided functions are such; most of the 139 without a window
  have a line of spot_meta.rs or qtys that the compiler copied into them.
- Two rows by published ruling (`0x3c42880`, `0x3c47b60`) rest on neighbours; they are probable.
- A `from` row of state.tsv shows what a caller hands over, not the type that the source names: a function that takes `&SpotMeta` and one that takes the list inside it get the same pointer. That is why SpotMeta needs
  a read from 0x20 on, and Exchange a read from 0x60 on.
- The type table gives BolePool to exchange, the path of its file says l1-shared. The functions on it stay undecided until that is ruled.
- GrowthMode is assets by one sign (probable). If the type moves, the 22 rows that name it move with it.

## Reproduce

One command makes every table again from the binary and the registry of the checkout, checks them and writes [offline.log](offline.log) and MANIFEST.sha256. Run it after any owner change or new window:

    python3 -B research/work-items/RE-001-node115-assets-binary-inventory/rebuild.py
    python3 -B tools/run_tests.py --only tests/test_assets_binary_inventory_115.py

`inventory.py --check`, `measure.py --check` and `operands.py --check` test the committed tables only. The first run decodes the whole `.text` (one to two minutes) and keeps the result under
`work/`, which git ignores. [features.py](features.py) is that of the [vaults list](../RE-001-node115-vaults-binary-inventory/README.md), scan.py too. Code: MIT.
