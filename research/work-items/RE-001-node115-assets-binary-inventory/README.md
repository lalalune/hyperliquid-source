# RE-001 #3908: function list of assets, decided from the binary

- Component: `assets`. No gate changes. Nothing is matched here.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends. The binary is read as data and never run.
- Question: which functions make up assets, if the list is not taken from the registry, and what does the identity bar of
  [RE-015 constants](../RE-015-node115-constants-denominator/README.md) still miss for them?
- Second version of 2026-12-25. It follows the [ownership rules](../RE-001-node115-ownership-rules/rules.md) and an independent review of the first
  version, which counted 857 functions (900,038 B). 647 of them are still owned, 210 left and 145 are new.

## Result

| | Functions | Bytes |
| --- | ---: | ---: |
| **Owned** | **792** | **783,985** |
| strong: the body shows a type, a whole key or variant set, or a line that does not travel | 677 | 732,564 |
| probable | 115 | 51,421 |
| owned, raw-equal window | 154 | 26,092 |
| owned, equal outside relocation fields | 632 | 744,889 |
| **owned, no window or one that does not match** ([open.tsv](open.tsv)) | **6** | **13,004** |
| owned, registered under another component | 276 | 132,528 |
| **Undecided and not counted** ([weak.tsv](weak.tsv)) | **631** | **1,455,970** |
| of these, with a window under assets | 331 | 250,328 |
| of these, without a window | 300 | 1,205,642 |

A function is owned only by evidence in its body or a published ruling. "Registered under assets" is no evidence: 331 windows of assets show nothing that decides, and are not
counted here. (The [vaults list](../RE-001-node115-vaults-binary-inventory/README.md) counts such rows as weak.) They keep their owner on main.

Open functions: `0x3bf5120` (3,731 B), `0x38d9ee0` (2,816), `0x3c47b60` (2,446), `0x3c42880` (2,241), `0x421b2e0` (331) have no window; the window of `0x55c86c0` (1,439) does not match.
Three undecided windows of assets do not match either: `0x54e46c0`, `0x54e50b0`, `0x55c2db0`.

[inventory.tsv](inventory.tsv) gives decision, rule, strength and evidence for all 4,458 functions examined.

| What the decision rests on (column `how`) | Rule | Functions | Bytes |
| --- | --- | ---: | ---: |
| `derive-text`: text of a serde derive names a type of assets | R1 | 193 | 514,811 |
| `field-names`: the names of a whole field or variant set | R1 | 157 | 88,549 |
| `expecting`: the vtable of a visitor whose text names the type | R1 | 104 | 73,044 |
| `quantity-text`, `private-quantity`, `type-name`: debug text or newtype name of a quantity | R1 | 181 | 25,929 |
| `letter-keys`: keys of one or two letters, stored or compared byte by byte ([keys.tsv](keys.tsv)) | R1 | 24 | 10,498 |
| `by-hand`: [decisions.tsv](decisions.tsv), each with conditions that are tested in the binary | R1 | 31 | 9,442 |
| `receiver`: works on one SpotMeta or PerpMeta and no other state | R4 | 46 | 17,935 |
| `own-line`: only lines of assets that stay at home | R5a | 29 | 16,990 |
| `rules`: answer of effects.tsv | R1, P | 27 | 26,787 |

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
| different answers for equal bodies | each address decided alone | equal bodies (code, callees, keys, types, lines) get the strongest answer |

R4 needs a proof, not a guess: receiver.py follows the argument registers, and takes a function only if one of them is read at the offsets with which the index line of SpotMeta or
PerpMeta is inlined (or handed to a proved method), and no other pointer argument is read as a state. This accepts 46 functions; the review counted 71 candidates by argument alone.

[differences.tsv](differences.tsv) lists all 138 functions on which this table and `effects.tsv` of the rules differ, with the evidence of this table. 133 of them are owned here and weak or absent there: receivers,
short keys and variant sets that the rules table did not read. Three (`0x2420800`, `0x46ddef0`, `0x50d9040`) are visitors of AssetWire. Two (`0x25de4b0`, `0x50bec50`) rest there on an equal
body that shows nothing itself.

## Moves

[moves.tsv](moves.tsv) lists every owner change that a strong or probable row asks for. Scope `now`: 236 functions (100,321 B) into assets, 132 (156,587 B) out of it. Scope `peer`:
81 functions (92,224 B) with action-wire, fees, bridge or transport on one side, or that the other session lands itself. A weak row never changes an owner.

## The other parts of the identity bar

[measure.py](measure.py) finds every branch and every rip-relative operand of the 792 functions again; [operands.py](operands.py) joins them with the
[operand audit](../RE-001-node115-five-operand-audit/README.md). The numbers are in [measure.json](measure.json) and [operands.json](operands.json).

| Part | Count | Open |
| --- | ---: | --- |
| Unwind records ([unwind.tsv](unwind.tsv)) | 792 | 35 without a verdict; 14 equal except for the padding at the end |
| `.rodata` addresses ([data.tsv](data.tsv)) | 840 | 135 in no registered data window, used by 69 functions |
| `.data.rel.ro` addresses | 319 | 25 in none, used by 28 functions |
| `.data` addresses | 6 | none |
| Functions called or jumped to ([calls.tsv](calls.tsv)) | 1,604 | 5 without a window: `0x22f8440` `0x3bfb650` `0x421b2e0` `0x469f430` `0x4e386d0`; the window of `0x298d2f0` (alloy_primitives) does not match |
| Functions only taken by address | 12 | none |
| Calls and jumps through a register or a table | 438 | no static target; not resolved |
| Contents behind data operands ([operands.tsv](operands.tsv)) | 4,832 fields | 3,908 in 592 functions: 4 differ, 27 have only a placeholder, 3,420 were never recorded, 457 are in functions that the audit does not cover |

A data window that holds an address says nothing about the comparison of one reference. That is the last row. There, only a compared content counts as done.

## Limits

- A function without a type, key, line or proved receiver cannot be given to a component by its body. The 631 undecided functions are such; most of the 300 without a window
  have a line of spot_meta.rs or qtys that the compiler copied into them.
- Two rows by published ruling (`0x3c42880`, `0x3c47b60`) rest on neighbours; they are probable.
- R5a gives `0x55c86c0` and the setters of SpotMeta in the exchange unit (`0x2c54190` and eight copies of that kind) to assets, although their place says exchange.
- GrowthMode is assets by one sign (probable). If the type moves, the 22 rows that name it move with it.

## Reproduce

One command makes every table again from the binary and the registry of the checkout, checks them and writes [offline.log](offline.log) and MANIFEST.sha256. Run it after any owner change or new window:

    python3 -B research/work-items/RE-001-node115-assets-binary-inventory/rebuild.py
    python3 -B tools/run_tests.py --only tests/test_assets_binary_inventory_115.py

`inventory.py --check`, `measure.py --check` and `operands.py --check` test the committed tables only. The first run decodes the whole `.text` (one to two minutes) and keeps the result under
`work/`, which git ignores. [features.py](features.py) is that of the [vaults list](../RE-001-node115-vaults-binary-inventory/README.md), scan.py too. Code: MIT.
