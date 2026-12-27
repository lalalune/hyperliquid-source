# RE-001 #3916: function list of risk, decided from the binary, and what its identity gate still needs

- Component: `risk` (part of #3916). No gate changes, no window moves, nothing is matched here.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
  The binary is read as data and never run.
- Question: which functions make up risk if the list is not taken from the registry, and what is missing for each point of the identity bar?
- It follows the [ownership rules](../RE-001-node115-ownership-rules/rules.md) and the form of the
  [staking list](../RE-001-node115-staking-binary-inventory/README.md). State of main: `a1580c572a` (2026-12-26), after an independent review (last section).

**The identity gate is not ready.** 42 counted functions (214,542 bytes) have no window, 3 have a window that does not match, 80 are equal only outside
relocation fields, and for most data operands of the matched ones nobody recorded what the compiled object held.

## The list

| | Functions | Bytes |
| --- | ---: | ---: |
| **Counted** | **982** | **1,432,328** |
| strong: a type, key set or own Location shows the owner, or a published ruling | 392 | 660,465 |
| probable | 220 | 505,217 |
| weak: no type, key set or line of the body has an owner in the tables of the rules, they stay as on main ([weak.tsv](weak.tsv)) | 370 | 266,646 |
| Registered under risk on main, without a dependency tag | 955 | 997,798 |

| State on main | Functions |
| --- | ---: |
| raw-equal | 857 |
| equal outside relocation fields | 80 |
| window of the right extent whose code differs (MarginTable writers `0x274e900` `0x38b60e0` `0x4d71b30`) | 3 |
| no window ([open.tsv](open.tsv)) | 42 |

[inventory.tsv](inventory.tsv) has decision, rule, strength and evidence for all 18,869 functions examined. 291 of them are undecided and not counted
(`summary.json`); each says what would decide it. The strength of a row is that of its best evidence, so a weak row is a guess of main and not a finding.
173 of the 370 weak bodies do hold names (single letters, JSON keys of the info replies, `struct UserState`, `StandaloneOutcome`/`Question`), but of a type that no table gives an owner.

**Owner moves that strong or probable rows ask for** ([moves.tsv](moves.tsv)): 419, none made here. In: 202 (foundation/vendored-crates 65, assets 56,
foundation 19, action-wire 18, exchange 14, dex-registry 12, action-wire/vendored-crates 8, others 10). Out: 217 (action-wire 95, foundation/vendored-crates 46, assets 31,
foundation 23, foundation/rust-core 19, orderbook 2, staking 1). The 121 that touch action-wire are marked `peer` and need the yes of the session that owns it.

## Where this list and the others disagree

- **Counted by nobody:** the 95 functions that go to action-wire. Its list has all of them as not counted, some because the type `RawMarginTable`, `RawMarginTier` or `ScalarUpdates` was risk in
  the older type table; the steps T2 and T3 of the rules give these types to action-wire. All are matched. The dex-registry list gives risk five more on their callers alone
  (`0x1841590` `0x2751780` `0x2fc8010` `0x3d4d7f0` `0x4819210`); callers prove nothing (R6), so they are not counted here either.
  The assets list gives risk two writers of `lowerBound` and `maxLeverage`, `0x28979c0` and `0x469c700`; the published answer says RawMarginTier, action-wire, and is followed here.
- **Counted twice:** `0x4481380` and `0x4481b40` (orderbook; they hold the fields of Clearinghouse and, inside it, those of OpenOrderTracker); `0x51772c0` (orderbook; its body compares only
  `Oracle` and `ReferenceOracle`, the names of OrderWireSerde stand behind them in .rodata); `0x3c11570` (orderbook, weak there); `0x276b430` `0x446bdd0` `0x4482830` (assets, weak there);
  `0x22e6ba0` `0x3bfd020` `0x4824bc0` `0x5af02c0` (exchange, weak there); `0x2b70b60` `0x366c3a0` `0x3d2fa20` `0x56764b0` (abci, weak there); `0x1840820` `0x48184a0` `0x1f76fb0` `0x401ad80` `0x408f330` (foundation);
  18 readers of the two margin mode enums (action-wire, there by their callers or without a name).
- **Left with fees:** `0x22f06c0` and `0x3c10000` work on SpotClearinghouse (R4), but the fees list counts them as the settlement of spot fills. Its session decides.
- The 12 rows of PerpData and UserData that stand under orderbook stay there: only OpenOrderTracker holds the two types.

## The bar, point by point

| Point | Result | Open rows |
| --- | --- | --- |
| 1 a window for each function | 940 of 982; 3 of them do not match | [open.tsv](open.tsv) |
| 2 raw-equal | 857 | 80 relocation-qualified, 45 open |
| 3 relocation fields | 2,078 fields of 83 functions not filled (72 of them in the 3 windows that do not match): 1,995 reach a registered window, 65 an import, 3 thread-local storage, 15 an address without a data window. Every destination could be read. 20,664 filled fields sit on an operand of their type and reach a function, an import or data; none is misplaced. For 22 functions the registry chain names no fields | [fields.tsv](fields.tsv) |
| 4 callees | 3,085 functions called or jumped to, 39 without a window (14 of them counted here); 26 taken by address, 0 without | [calls.tsv](calls.tsv) |
| 5 data | 1,963 addresses, 166 without a data window: `.rodata` 131, `.data.rel.ro` 30, `.data` 5 | [data.tsv](data.tsv) |
| 6 unwind records | 896 equal, 2 differ in end padding only, 1 differs (`0x447f950`), 83 without a verdict: 42 functions without a window, 3 that do not match, 38 matched ones | [unwind.tsv](unwind.tsv) |
| operand content | of 7,456 data operands 2,774 equal, 151 differ in a source path or line, 2 differ, 84 were never compiled, 4,445 not recorded | [audit/](audit/) |
| reused bodies | 73 rows carry the body of another function; 14 of them have a text or callee that disagrees or no witness | [audit/reuse.tsv](audit/reuse.tsv) |

- **Two contents are wrong**: `0x2d180d0` and `0x38b88b0` are registered as the serializer of OraclePxs, but the compiled body is that of `EvmRawTxAction`; its key is `data` where #115 has `pxs2`.
- **84 placeholders**: the `Visitor::expecting` functions of RE-001-node115-first-party-debug-wave1-census were compiled with a run of `x` in place of the type name.
- **Other type**: 12 small newtype readers carry a body that names Unvalidated, BridgeEpoch, UsdcRoughNtli or Hip3Deployer where #115 names RawLeverage, MaxLeverage, MarginTableId or PxEmaTracker.
- "Not recorded" is open, not a pass: no packet kept the compiled content, and no harness was built again here.
- 931 calls and jumps go through a register or a table and are not resolved.

## How a function is decided

[scan.py](scan.py), [features.py](features.py), [rules.py](rules.py) and [bodykeys.py](bodykeys.py) are the files of the staking list; only the cache path differs. They decode all 135,313 functions
and do not read the registry. [spec.py](spec.py) holds what is special to risk. [inventory.py](inventory.py) decides in this order:

1. [decisions.tsv](decisions.tsv): 54 functions decided by reading, refused if the call graph (where one is stated) or the names in the body show something else.
2. A strong or probable answer of the ownership rules (round 3, then answers.tsv, then effects.tsv). [differences.tsv](differences.tsv) has the one that is contradicted.
3. Evidence of its own: derive or expecting text (R1), a key set (R1, [keys.tsv](keys.tsv)), all first-party Locations in l1/src/clearinghouse/ or l1/src/spot_clearinghouse/ (R5a; lines that travel are left out).
4. The state it works on (R4, probable, [receivers.tsv](receivers.tsv)): 41 functions whose first argument is Clearinghouse or SpotClearinghouse. 28 come from `state.tsv` of the
   [assets list](../RE-001-node115-assets-binary-inventory/README.md), which gave them to risk while no list counted them; 13 were found here the same way. `--check` follows each argument in the binary.
5. A type that the steps T2 and T3 give to another component (`types.tsv` of the rules, `HELD` in spec.py).
6. Library code (R2, R3), then main (R7, weak), else undecided.

A type whose table row rests only on a split of callers (FundingTracker and six more in spec.py) gives a probable row, not a strong one.

[measure.py](measure.py) finds every branch and rip-relative operand again. [fields.py](fields.py) follows each row to the candidate of the same compile that recorded its fields.
[audit/](audit/) holds the scripts of [RE-001-node115-five-operand-audit](../RE-001-node115-five-operand-audit/README.md), run for this list. Changed there: the functions come from
inventory.tsv, and a format template is compared up to its own end, because a record had kept its neighbours too.

## Limits

- Ownership is inferred. 370 weak rows may belong elsewhere; labels of main were not used as evidence.
- 11 functions that other lists name as risk leads without a window are not counted, because nothing in them shows an owner: `0x2370c80` `0x23795c0` `0x276d4d0` `0x3c09590`
  `0x3c42130` `0x3d6cff0` `0x447edf0` `0x44868f0` `0x4488e00` `0x5b02270` `0x5b810d0`.
- The search for receivers stopped at functions above 30,000 bytes, at states with more than 25 callers, and at bodies that took more than 8 seconds; more may exist.
- A filled field on an operand of its type does not show that the compiled operand meant the same function or object.
- Data: only objects that code refers to directly. "In a data window" repeats what the registry says.
- Owner, state and data windows are those of main at the time above; `--check` does not read the byte index.

## Independent review, 2026-12-26

- States, bytes and strengths of the first version were counted again from the registry rows and bodies with a second comparison: no difference.
- GNU objdump finds the same 3,111 callees, 931 indirect calls and 1,963 data addresses, and the same ones without a window. The open fields were counted from the rows.
- 30 counted functions and 32 neighbours were read, then the names in all weak bodies, and equal bodies were looked for among all functions of the binary. That corrected:
  - 26 weak rows write the whole field set of RawMarginTier (12), RawMarginTable (9) or ScalarUpdates (5). The first version said that their bodies show nothing. They go to action-wire, like the readers of these types.
  - `0x366c3a0` (abci on main, weak in its list) is an equal body of `0x29a08e0` and `0x517ec20` and passes the type name OracleKindMap: counted here now.
  - 17 weak rows are strong: variants of ReferenceOracleScalar and ReferenceOracleMode, Debug of RawLeverage and MarginTableId, OracleKindMap.
  - 14 fields of `0x5b01050` stood as open although the row is raw-equal.
- Not settled: the visitors of `usdtUsdcPx`, `nativePx` serve both ScalarUpdates and ReferenceOracleScalar; those of `Oracle`, `ReferenceOracle` and of `C`, `Cross`, `I`, `Isolated` pass no type name. They stay weak.

## Reproduce

Python 3.12 with capstone and numpy. The first run decodes the binary into `work/risk-binary-inventory/`.

```
python3 research/work-items/RE-001-node115-risk-binary-inventory/inventory.py --check
python3 research/work-items/RE-001-node115-risk-binary-inventory/measure.py --check
python3 research/work-items/RE-001-node115-risk-binary-inventory/fields.py --check
python3 -B research/work-items/RE-001-node115-risk-binary-inventory/audit/audit.py --check
python3 -B research/work-items/RE-001-node115-risk-binary-inventory/audit/reuse.py
python3 tools/run_tests.py --only tests/test_risk_binary_inventory_115.py
```

[offline.log](offline.log) is the output of the first five.
