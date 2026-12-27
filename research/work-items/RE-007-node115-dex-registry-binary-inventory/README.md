# RE-007 #3920: function list of dex-registry, decided from the binary, and what its identity gate still misses

- Component: `dex-registry` (part of #3920). No gate change, no window move, no new match.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends. The binary is read as data and never run.
- Question: which functions make up dex-registry if the list does not come from the registry, and what do they miss against the identity bar?
- Owner, state and data windows are those of main at `d515bb09b4` (2026-12-26). A second reader corrected the first version; see [Review](#review).

## Result

| | Functions | Bytes |
| --- | ---: | ---: |
| **Counted** | **533** | **708,914** |
| strong: a type, a key set or a source line that stays at home shows it | 305 | 500,368 |
| probable | 74 | 90,985 |
| weak: nothing in the body shows the owner, they stay as on main ([weak.tsv](weak.tsv)) | 154 | 117,561 |

| State | Functions |
| --- | ---: |
| raw-equal | 513 |
| equal outside relocation fields | 18 |
| no window: `0x4469de0`, 2,681 B, creation of a perp DEX | 1 |
| `other-extent`: `0x2703230`, 1,969 B, a fold over `Order`; the registered compiled body has 1,974 B and is not a match | 1 |

**This is not the whole module.** [undecided.tsv](undecided.tsv) has 200 functions (915,762 B) that use a counted function, hold a line of `l1/src/dex_registry/` or were led here by an earlier table, and
show no owner. Other binary inventories count 91 of them. **109 (333,877 B) are in no inventory.** Two causes: 373 functions hold a line of `l1/src/dex_registry/`, but lines 11 and 17 of
`clearinghouses.rs` and 29 and 34 of `perp_dex.rs` are inlined accessors that travel through the exchange, so they prove nothing (rule R5a); and callers are a lead, never an owner (R6).
The gate cannot be judged before these 109 have an owner.

## What the gate still misses

| Point of the bar | Checked | Open | Rows |
| --- | --- | ---: | --- |
| 1, 2. window for every function, raw-equal | 533 functions | 2 without a match, 18 equal only outside relocations | [open.tsv](open.tsv) |
| 3. relocation fields left open | 531 windows | 69 fields in the 18 functions whose bytes differ from #115; each destination is known, 4 of them have no window | [fields.tsv](fields.tsv) |
| 3. operands without a relocation record | 531 windows | 40 in 9 windows: a packet filled the bytes and kept no record of the field | [unrecorded.tsv](unrecorded.tsv) |
| 4. call, jump and GOT destinations | 1,493 functions called or jumped to | 58 without a window; none of them is counted here | [calls.tsv](calls.tsv) |
| 4. name of the compiled callee | 8,561 fields that reach code | 5,813 without a recorded symbol, in 302 windows | [callees.tsv](callees.tsv) |
| 5. data destinations | 1,099 addresses | 83 without a data window: `.rodata` 72, `.data.rel.ro` 11, `.data` 0 | [data.tsv](data.tsv) |
| 6. unwind and LSDA records | 533 functions | 8: 4 without a verdict (`0x25d5950` `0x2703230` `0x4469de0` `0x50bb630`), 4 differ in padding (`0x22b2120` `0x22b2750` `0x5aca0f0` `0x5acab10`) | [unwind-open.tsv](unwind-open.tsv) |
| 7. content of data operands | 4,202 operands in 483 windows | 3,060 not recorded, in 415 windows; 23 never compiled; 29 with another path or line | [operands.tsv](operands.tsv), [notable.tsv](notable.tsv) |
| 7. bodies carried over from another window | 24 | 6 where one callee agrees and another differs | [reuse.tsv](reuse.tsv) |

- 460 of the called functions are equal outside relocation fields only.
- 13 of the 26 relocation fields of `0x2beecd0` already hold the bytes of #115, but in a body that was compiled for another type. They are not open bytes; the callee question is the row of reused bodies.
- *Not recorded* is open, not a pass: no packet kept what the compiled object holds there, and nothing was compiled again here.
- *Never compiled*: 23 `Visitor::expecting` bodies whose harness has a run of `x` in place of the type name, among them `struct Hip3Schema` and `tuple struct Clearinghouses`.
- 21 operands of three windows (`0x19fd1b0` and its two copies) are marked `differs`. The recorded object starts with the 20 or 22 bytes of the format template of #115, up to its zero end byte,
  and runs on into the next template. `gate.py --check` tests that. The class is left as the audit gave it; the texts agree.
- 429 calls and jumps go through a register or a table and have no static target.

## Owners

[moves.tsv](moves.tsv) proposes 196 owner changes and makes none: 145 away from dex-registry, 51 to it. `peer` rows need the yes of the session that owns the other side.
The largest groups are 39 to action-wire (most of them readers and writers of `Hip3DeployAction` and `RegisterAsset`), 40 to exchange (`Annotation`, `KeywordHint`, `GasAuction`), 17 to risk, and 25 from action-wire
(19 of `Hip3SubDeployerActionVariant`, answered in `answers-round-3.tsv` of the ownership rules, and six of `Hip3StarSubDeployerVariant`).

31 counted functions are in another binary inventory as well ([counted-twice.tsv](counted-twice.tsv)): 25 of `Hip3SubDeployerActionVariant` and `Hip3StarSubDeployerVariant` in action-wire, and in orderbook six writers that hold the
field names of `PerpDex` and pass the type name `Books` for its first field. The outer type decides (R1), so they stay here.

Four functions that stand under dex-registry by registration alone are left to the list that has evidence: `0x2c2cf50` `0x2c2d6f0` `0x2c2f930` (exchange) and `0x2c02dd0` (action-dispatch).

Not settled: the owner of `Hip3SchemaInput`. The reviewed table says dex-registry, the type rule T3 says action-wire. Its three `expecting` functions stay weak.

## Review

A second reader counted the list again from the shards and the ELF without the code of this packet, read 29 counted functions and 30 of neighbouring modules, and found the calls, the data addresses and the
open relocation fields again by another route (objdump, readelf, byte comparison). The counts held. Two of the 29 functions were wrong; what they and the neighbours led to:

- `0x2703230` was missing. The registry holds a compiled body of another length for it, and the script read the matched windows only. It counts as open, weak.
- `modifyApproval`, `modifyBackstopLiquidatorApproval` and the six keys after them belong to `Hip3StarSubDeployerVariant`, the payload of `hip3Star`, not to `Hip3SubDeployerActionVariant`. Its 16 functions
  stay, probable instead of strong, because only its holder shows the owner (T3). Nine more bodies that read this type were missing: `0x2b963d0` `0x2b96890` `0x2b96b70` `0x2bc6c60` `0x4449ec0` `0x444a2c0`
  `0x444a5a0` `0x546db90` `0x546df90`.
- Eight library bodies were counted because their callers are here, which rule R6 does not allow: `0x229bce0` `0x229cf20` `0x5ab8240` `0x5ab8bd0` `0x5ab9560` (`next` and `size_hint` of `Chain`) and
  `0x5b798d0` `0x5b86af0` `0x231d880` (collects into a `Vec`).
- `0x3c48b40` works on `SpotMeta` (assets). `0x2a83ae0` and `0x2a88650` were registered under dex-registry after the first version; they work on `Exchange`, as `state.tsv` of the assets inventory
  proves, and are not counted.
- The open relocation fields were counted from the records, not from the bytes.

Lead for exchange, no decision: `0x556a2a0` `0x556ab20` `0x556b3a0` `0x556bc00` `0x556f580` `0x556fdf0` have the shape of `0x2c2cf50` `0x2c2d6f0` `0x2c2f930`, but hold no line that shows it. They stay weak.

## How a function is decided

The rules are those of [RE-001-node115-ownership-rules](../RE-001-node115-ownership-rules/rules.md). `features.py`, `rules.py` and `bodykeys.py` are the files of the
[staking inventory](../RE-001-node115-staking-binary-inventory/README.md); `scan.py` differs in the place of its cache. They decode all 135,313 functions of the frame table and do not read the registry
to find candidates. The first that applies decides:

1. [decisions.tsv](decisions.tsv), decided by reading, if the call graph still shows what the row states.
2. The body names only types of [spec.py](spec.py), holds only lines of the component that do not travel, is an anchor of [anchors.tsv](anchors.tsv), or holds a key set of [keys.tsv](keys.tsv).
3. A type or key set of another component, then the strong and probable answers of the ownership rules. None is contradicted.
4. Otherwise the function stays as on main, weak, or is undecided.

[library.tsv](library.tsv) has the 5,599 functions that main tags as library code of another component and that a candidate rule only touched.

## Limits

- 154 of the 533 rest on the registration alone. A later proof can move them.
- `0x4469de0` rests on an anchor: what the function does is shown by [creation](../RE-007-i3920-dex-creation-success/README.md), not by a type in its body.
- Raw-equal does not prove the operands: many relocation fields were filled with the destination read from #115. The rows of points 3, 4 and 7 measure what is missing for that.
- `operands.tsv` and `reuse.tsv` were made with the scripts of [RE-001-node115-five-operand-audit](../RE-001-node115-five-operand-audit/README.md) on this list. `gate.py --check` finds the operands
  again and recounts; it does not judge the contents again.
- The scan came from the cache of an earlier run of the same code; a second frame reader and a second decoder of the counted functions agree with it.

## Reproduce

Python 3.12 with capstone. The first run decodes the binary into `work/dex-registry-binary-inventory/`.

```
python3 research/work-items/RE-007-node115-dex-registry-binary-inventory/inventory.py --check
python3 research/work-items/RE-007-node115-dex-registry-binary-inventory/measure.py --check
python3 research/work-items/RE-007-node115-dex-registry-binary-inventory/gate.py --check
python3 tools/run_tests.py --only tests/test_dex_registry_binary_inventory_115.py
```

[offline.log](offline.log) is the output of the three checks. New code is MIT.
