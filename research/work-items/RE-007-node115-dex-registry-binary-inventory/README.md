# RE-007 #3920: function list of dex-registry, decided from the binary, and what its identity gate still misses

- Component: `dex-registry` (part of #3920). No gate change, no window move, no new match.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends. The binary is read as data and never run.
- Question: which functions make up dex-registry if the list does not come from the registry, and what do they miss against the identity bar?
- Owner, state and data windows are those of main at `6927667bd3` (2026-12-26). Not reviewed by a second reader yet.

## Result

| | Functions | Bytes |
| --- | ---: | ---: |
| **Counted** | **532** | **712,513** |
| strong: a type, a key set or a source line that stays at home shows it | 321 | 512,664 |
| probable | 49 | 69,721 |
| weak: nothing in the body shows the owner, they stay as on main ([weak.tsv](weak.tsv)) | 162 | 130,128 |

| State | Functions |
| --- | ---: |
| raw-equal | 516 |
| equal outside relocation fields | 15 |
| without a registered match: `0x4469de0`, 2,681 B, creation of a perp DEX | 1 |

**This is not the whole module.** [undecided.tsv](undecided.tsv) has 197 functions (871,430 B) that use a counted function, hold a line of `l1/src/dex_registry/` or were led here by an earlier table, and
show no owner. Other binary inventories count 85 of them. **112 (340,343 B) are in no inventory.** Two causes: 373 functions hold a line of `l1/src/dex_registry/`, but lines 11 and 17 of
`clearinghouses.rs` and 29 and 34 of `perp_dex.rs` are inlined accessors that travel through the exchange, so they prove nothing (rule R5a); and callers are a lead, never an owner (R6).
The gate cannot be judged before these 112 have an owner.

## What the gate still misses

| Point of the bar | Checked | Open | Rows |
| --- | --- | ---: | --- |
| 1, 2. window for every function, raw-equal | 532 functions | 1 without a match, 15 equal only outside relocations | [open.tsv](open.tsv) |
| 3. relocation fields left open | 531 windows | 73 fields in the 15 functions; each destination is known, 5 of them have no window (all in `0x2beecd0`) | [fields.tsv](fields.tsv) |
| 3. operands without a relocation record | 531 windows | 40 in 9 windows: a packet filled the bytes and kept no record of the field | [unrecorded.tsv](unrecorded.tsv) |
| 4. call, jump and GOT destinations | 1,500 functions called or jumped to | 59 without a window; none of them is counted here | [calls.tsv](calls.tsv) |
| 4. name of the compiled callee | 8,560 fields that reach code | 5,803 without a recorded symbol, in 300 windows | [callees.tsv](callees.tsv) |
| 5. data destinations | 1,099 addresses | 93 without a data window: `.rodata` 82, `.data.rel.ro` 11, `.data` 0 | [data.tsv](data.tsv) |
| 6. unwind and LSDA records | 532 functions | 7: 3 never compared (`0x25d5950` `0x4469de0` `0x50bb630`), 4 differ in padding (`0x22b2120` `0x22b2750` `0x5aca0f0` `0x5acab10`) | [unwind-open.tsv](unwind-open.tsv) |
| 7. content of data operands | 4,172 operands in 475 windows | 3,040 not recorded, in 407 windows; 23 never compiled; 29 with another path or line | [operands.tsv](operands.tsv), [notable.tsv](notable.tsv) |
| 7. bodies carried over from another window | 21 | 6 where one callee agrees and another differs | [reuse.tsv](reuse.tsv) |

- 453 of the called functions are equal outside relocation fields only.
- *Not recorded* is open, not a pass: no packet kept what the compiled object holds there, and nothing was compiled again here.
- *Never compiled*: 23 `Visitor::expecting` bodies whose harness has a run of `x` in place of the type name, among them `struct Hip3Schema` and `tuple struct Clearinghouses`.
- 21 operands of three windows (`0x19fd1b0` and its two copies) are marked `differs`. The recorded object starts with the 20 or 22 bytes of the format template of #115, up to its zero end byte,
  and runs on into the next template. `gate.py --check` tests that. The class is left as the audit gave it; the texts agree.
- 420 calls and jumps go through a register or a table and have no static target.

## Owners

[moves.tsv](moves.tsv) proposes 176 owner changes and makes none: 134 away from dex-registry, 42 to it. `peer` rows need the yes of the session that owns the other side.
The largest groups are 39 to action-wire (most of them readers and writers of `Hip3DeployAction` and `RegisterAsset`), 38 to exchange (`Annotation`, `KeywordHint`, `GasAuction`), 17 to risk, and 19 from action-wire
(`Hip3SubDeployerActionVariant`, answered in `answers-round-3.tsv` of the ownership rules).

25 counted functions are in another binary inventory as well ([counted-twice.tsv](counted-twice.tsv)): the 19 of `Hip3SubDeployerActionVariant` in action-wire, and in orderbook six writers that hold the
field names of `PerpDex` and pass the type name `Books` for its first field. The outer type decides (R1), so they stay here. All 25 are raw-equal.

Four functions that stand under dex-registry by registration alone are left to the list that has evidence: `0x2c2cf50` `0x2c2d6f0` `0x2c2f930` (exchange) and `0x2c02dd0` (action-dispatch).

Not settled: the owner of `Hip3SchemaInput`. The reviewed table says dex-registry, the type rule T3 says action-wire. Its three `expecting` functions stay weak.

## How a function is decided

The rules are those of [RE-001-node115-ownership-rules](../RE-001-node115-ownership-rules/rules.md). `features.py`, `rules.py` and `bodykeys.py` are the files of the
[staking inventory](../RE-001-node115-staking-binary-inventory/README.md); `scan.py` differs in the place of its cache. They decode all 135,313 functions of the frame table and do not read the registry
to find candidates. The first that applies decides:

1. [decisions.tsv](decisions.tsv), decided by reading, if the call graph still shows what the row states.
2. The body names only types of [spec.py](spec.py), holds only lines of the component that do not travel, is an anchor of [anchors.tsv](anchors.tsv), or holds a key set of [keys.tsv](keys.tsv).
3. A type or key set of another component, then the strong and probable answers of the ownership rules. None is contradicted.
4. Otherwise the function stays as on main, weak, or is undecided.

[library.tsv](library.tsv) has the 5,578 functions that main tags as library code of another component and that a candidate rule only touched.

## Limits

- 162 of the 532 rest on the registration alone. A later proof can move them.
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
