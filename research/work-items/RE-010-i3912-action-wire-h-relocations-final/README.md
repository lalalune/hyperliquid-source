# RE-010 #3912: the last relocation fields of the action-wire windows, slice h of a to h

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and
never run. Method and rules: `RE-001-node115-relocation-engine/README.md`; `rebuild.py` calls that engine.

## Question

The registered first-party action-wire windows from 0x53ca100 to 0x5c50000 equal #115 outside their relocation fields. Where does each
field go, is that destination right for its type, and can the windows be filled?

## Result

| | |
| --- | ---: |
| windows, bytes | 431, 380,170 |
| raw-equal bytes before and after | 354,845, 380,170 |
| raw-equal windows after | 431 |
| fields filled, of 7,406 | 7,406 |
| **predicted without reading the field, all confirmed** | **163** |
| **only read from #115** | **7,243** |
| of these, supported by nothing but operand and destination type | 6,634 |

Almost all destinations are therefore read from #115 and not rebuilt, under the owner's decision of 2026-12-17. Every one was
decoded from its instruction and is valid for its type: calls and code pointers reach the start of a function or a `.plt` stub, GOT
fields a relocated slot, jump tables instructions of the window. No byte outside a relocation field changed.

| prediction rule | fields | | read fields also supported by | fields |
| --- | ---: | --- | --- | ---: |
| `got-import` | 2 | | body | 7 |
| `got-window-symbol` | 71 | | constant | 113 |
| `jump-table` | 49 | | instance | 6 |
| `plt` | 2 | | nothing else | 6,634 |
| `unique-constant` | 38 | | peer | 389 |
| `window-symbol` | 1 | | table | 94 |

| destination | fields |
| --- | ---: |
| .data.rel.ro | 548 |
| .rodata | 1,325 |
| function | 4,041 |
| got function | 1,052 |
| got import | 242 |
| jump table | 142 |
| plt | 56 |

## Windows left out

These rows are not changed; their field bytes stay open until a body with the right content is compiled.

- `0x54a9a40`: wrong instance: the reused body of 0x28bb280 has another text or table at +40, +76.
- `0x5745a80`: the source that compiled this body has another name than #115 for tuple variant VoteGlobalAction::DeployGasAuctionChange with 2 elements.
- `0x57462b0`: the source that compiled this body has another name than #115 for tuple variant VoteGlobalAction::QuarantineUser with 2 elements.
- `0x57466c0`: the source that compiled this body has another name than #115 for tuple variant VoteGlobalAction::DisableCValidator with 2 elements.
- `0x5747450`: the source that compiled this body has another name than #115 for tuple variant VoteGlobalAction::UserCanLiquidate with 2 elements.
- `0x5747d00`: the source that compiled this body has another name than #115 for tuple variant VoteGlobalAction::ModifyBroadcaster with 2 elements.
- `0x5748110`: the source that compiled this body has another name than #115 for tuple variant VoteGlobalAction::DisableNodeIp with 2 elements.
- `0x57484d0`: the source that compiled this body has another name than #115 for tuple variant VoteGlobalAction::CancelUserOrders with 2 elements.
- `0x57488e0`: the source that compiled this body has another name than #115 for tuple variant VoteGlobalAction::UserIsUnrewarded with 2 elements.
- `0x5748cf0`: the source that compiled this body has another name than #115 for tuple variant VoteGlobalAction::SetMaxOiPerSecond with 2 elements.
- `0x5753490`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::SetHardPolicy with 3 elements.
- `0x57691e0`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::SetCoreWriterActionEnabled with 3 elements.
- `0x576d360`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::ModifyNonCirculatingSupply with 3 elements.
- `0x576f320`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::ModifyCStakingChangeSignerDelays with 2 elements.
- `0x5775200`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::SetPerpDexMaxNUsersWithPositions with 2 elements.
- `0x57776d0`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::ModifyReferrer with 3 elements.
- `0x577a470`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::HaltPerpTrading with 2 elements.
- `0x577d640`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::SetEvmBlockDuration with 2 elements.
- `0x577e340`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::SetPerpDexOpenInterestCap with 2 elements.
- `0x577fc70`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::SetPerpDexTransferLimits with 3 elements.
- `0x5783f30`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::SetHip3BackstopLiquidatorParams with 4 elements.
- `0x5786930`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::SetPerpDexOpenInterestSzCapPerPerp with 2 elements.
- `0x5791d30`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::SetOutcomeConstants with 8 elements.
- `0x5798f30`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::SetReserveAccumulator with 3 elements.
- `0x579a3b0`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::SetPerpDexDailyPxRange with 2 elements.
- `0x57a3650`: wrong instance: the compiled body belongs to 0x21d4830, and #115 has another function behind a call here (RE-001-node115-operand-content-audit, reuse.tsv).
- `0x57a3870`: wrong instance: the compiled body belongs to 0x21d4830, and #115 has another function behind a call here (RE-001-node115-operand-content-audit, reuse.tsv).
- `0x57a4430`: wrong instance: the compiled body belongs to 0x28fbb90, and #115 has another function behind a call here (RE-001-node115-operand-content-audit, reuse.tsv).
- `0x57a44a0`: wrong instance: the compiled body belongs to 0x28fbb90, and #115 has another function behind a call here (RE-001-node115-operand-content-audit, reuse.tsv).
- `0x57aaa60`: wrong instance: the compiled body belongs to 0x3b62880, and #115 has another function behind a call here (RE-001-node115-operand-content-audit, reuse.tsv).
- `0x57acb60`: wrong instance: the compiled body belongs to 0x18a66f0, and #115 has another function behind a call here (RE-001-node115-operand-content-audit, reuse.tsv).
- `0x592f850`: wrong instance: the compiled body belongs to 0x29ad750, and #115 has another function behind a call here (RE-001-node115-operand-content-audit, reuse.tsv).
- `0x59331a0`: wrong instance: the compiled body belongs to 0x53afc70, and #115 has another text or object here (RE-001-node115-operand-content-audit, reuse.tsv).
- `0x5933950`: wrong instance: the compiled body belongs to 0x2920cd0, and #115 has another text or object here (RE-001-node115-operand-content-audit, reuse.tsv).
- `0x5934a60`: wrong instance: the compiled body belongs to 0x2d43ed0, and #115 has another function behind a call here (RE-001-node115-operand-content-audit, reuse.tsv).
- `0x59d83a0`: wrong instance: the reused body of 0x3d322a0 has another text or table at +41.
- `0x5a2fe40`: wrong instance: the compiled body belongs to 0x26a7700, and #115 has another function behind a call here (RE-001-node115-operand-content-audit, reuse.tsv).
- `0x5c3edf0`: wrong instance: the reused body of 0x53d6710 has another text at +14.

## Predictions that named another form of the callee

The first run refuted calls to `Template::clone` here. #115 holds several compiled forms of these derived functions, and
the only form known by name was not the one called. The forms that are called are registered too, from packets that keep the name
in another place. `instances.json` lists them with that place, and `--check` reads it again. Such a name predicts no address any
more; the fields are read, with the check `instance`.

6 fields carry the check `instance`: 0 by a window whose own symbol names the function, 6 by a hand-named window (0x5430950+1333 to 0x54302f0, 0x5430950+2475 to 0x54302f0, 0x566e8e0+1333 to 0x566dbe0, 0x566e8e0+2475 to 0x566dbe0, 0x5b5ce60+1333 to 0x5b5c4f0, 0x5b5ce60+2475 to 0x5b5c4f0).

What #115 itself shows for the hand-named windows (compared on 2026-12-25, instruction by instruction):

- `Template::clone`: the seven registered forms 0x2938770, 0x2ce1160, 0x3d272f0, 0x5206760, 0x54302f0, 0x566dbe0 and 0x5b5c4f0 have 1,070 bytes
  and the same instructions, so every offset and stride agrees. Only five targets differ, and each is a pair: the clones of the
  B-tree map (1,289 bytes, same instructions) and of the deque (905, same), the drops of two byte buffers (48, same bytes) and of
  `UnvalidatedTemplateRole` (107, same bytes), and two copies of one alloc source Location (same path, line 306, column 46).

## Copies whose callees differ

7 windows reuse the compiled body of another window although a function they call has other code there. The body is the same
and the owner's decision counts such copies, but the instance that was compiled is not the one in #115. No text or table differs.
Window and source window:

0x53cdc20 (0x46d8280), 0x53d1170 (0x3c23cc0), 0x53dbda0 (0x5639630), 0x54830c0 (0x22ec540), 0x57e2cc0 (0x3d59cc0), 0x591f620 (0x44b4a70), 0x592b640 (0x44cac50).

**Correction.** The list above is not complete. `RE-001-node115-operand-content-audit` finds a callee with another body in 111 windows of this
slice. 104 of them name their own compiled function, whose callees were never compared with #115. All 111 are filled, but the compiled
instance is not proven to be the one of #115; they stay open. `RE-010-i3912-action-wire-right-callees-relocations-final/callees-differ.tsv` lists them.

## Limits

- "nothing else" means that no name, constant, table or equal body in the evidence supports the destination beyond its type. A
  source of another instance passes unless a name, a constant or a text gives it away. Before the selection, every window that shares
  its compiled body with another one was compared with it: texts, tables and type names. Every struct, enum and variant name that a
  filled field reaches was also looked up in the sources that the compiled body comes from; windows whose source has another name
  are left out above. A wrong text without such a name, in a body used only once, would not be found by this.
- A jump table without a bounds check in the code is checked by its leading entries only.
- The callee bodies, the data behind the operands and the unwind records are not compared here, and no gate is changed.
- `witnesses.json` and `previous.json` hold the registry as it was at the selection; `--check` does not depend on later changes.

## Reproduce

```sh
P=research/work-items/RE-010-i3912-action-wire-h-relocations-final
python3 $P/rebuild.py --check --self-test
python3 -m unittest tests.test_action_wire_relocations_final_115
```
