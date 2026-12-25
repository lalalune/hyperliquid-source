# RE-010 #3912: the last relocation fields of the action-wire windows, slice d of a to h

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and
never run. Method and rules: `RE-001-node115-relocation-engine/README.md`; `rebuild.py` calls that engine.

## Question

The registered first-party action-wire windows from 0x35c1ff0 to 0x43d0db0 equal #115 outside their relocation fields. Where does each
field go, is that destination right for its type, and can the windows be filled?

## Result

| | |
| --- | ---: |
| windows, bytes | 467, 871,456 |
| raw-equal bytes before and after | 808,747, 871,456 |
| raw-equal windows after | 467 |
| fields filled, of 17,938 | 17,938 |
| **predicted without reading the field, all confirmed** | **297** |
| **only read from #115** | **17,641** |
| of these, supported by nothing but operand and destination type | 16,321 |

Almost all destinations are therefore read from #115 and not rebuilt, under the owner's decision of 2026-12-17. Every one was
decoded from its instruction and is valid for its type: calls and code pointers reach the start of a function or a `.plt` stub, GOT
fields a relocated slot, jump tables instructions of the window. No byte outside a relocation field changed.

| prediction rule | fields | | read fields also supported by | fields |
| --- | ---: | --- | --- | ---: |
| `got-import` | 7 | | body | 10 |
| `got-peer-symbol` | 5 | | constant | 343 |
| `got-window-symbol` | 77 | | constant of another release | 25 |
| `jump-table` | 104 | | instance | 5 |
| `plt` | 5 | | nothing else | 16,321 |
| `unique-constant` | 93 | | peer | 726 |
| `window-symbol` | 6 | | table | 211 |

| destination | fields |
| --- | ---: |
| .data.rel.ro | 2,174 |
| .rodata | 3,899 |
| function | 8,350 |
| got function | 2,695 |
| got import | 355 |
| jump table | 314 |
| plt | 151 |

## Windows left out

These rows are not changed; their field bytes stay open until a body with the right content is compiled.

- `0x3676830`: wrong instance: the compiled body belongs to 0x23cbaa0, and #115 has another function behind a call here (RE-001-node115-operand-content-audit, reuse.tsv).
- `0x36ad180`: wrong instance: the compiled body belongs to 0x2d42e70, and #115 has another function behind a call here (RE-001-node115-operand-content-audit, reuse.tsv).
- `0x3aa8880`: the source that compiled this body has another name than #115 for tuple variant VoteGlobalAction::QuarantineUser with 2 elements.
- `0x3aa8c90`: the source that compiled this body has another name than #115 for tuple variant VoteGlobalAction::UserCanLiquidate with 2 elements.
- `0x3aa96f0`: the source that compiled this body has another name than #115 for tuple variant VoteGlobalAction::DisableCValidator with 2 elements.
- `0x3aa99d0`: the source that compiled this body has another name than #115 for tuple variant VoteGlobalAction::DeployGasAuctionChange with 2 elements.
- `0x3aa9d90`: the source that compiled this body has another name than #115 for tuple variant VoteGlobalAction::ModifyBroadcaster with 2 elements.
- `0x3aaa6b0`: the source that compiled this body has another name than #115 for tuple variant VoteGlobalAction::ModifyBroadcaster with 2 elements.
- `0x3aaa990`: the source that compiled this body has another name than #115 for tuple variant VoteGlobalAction::UserIsUnrewarded with 2 elements.
- `0x3aaac70`: the source that compiled this body has another name than #115 for tuple variant VoteGlobalAction::CancelUserOrders with 2 elements.
- `0x3aab810`: the source that compiled this body has another name than #115 for tuple variant VoteGlobalAction::DisableCValidator with 2 elements.
- `0x3aabc20`: the source that compiled this body has another name than #115 for tuple variant VoteGlobalAction::DeployGasAuctionChange with 2 elements.
- `0x3aabeb0`: the source that compiled this body has another name than #115 for tuple variant VoteGlobalAction::DisableNodeIp with 2 elements.
- `0x3aac140`: the source that compiled this body has another name than #115 for tuple variant VoteGlobalAction::DisableNodeIp with 2 elements.
- `0x3aacdc0`: the source that compiled this body has another name than #115 for tuple variant VoteGlobalAction::SetMaxOiPerSecond with 2 elements.
- `0x3aad1f0`: the source that compiled this body has another name than #115 for tuple variant VoteGlobalAction::QuarantineUser with 2 elements.
- `0x3aad4d0`: the source that compiled this body has another name than #115 for tuple variant VoteGlobalAction::UserIsUnrewarded with 2 elements.
- `0x3aadd50`: the source that compiled this body has another name than #115 for tuple variant VoteGlobalAction::CancelUserOrders with 2 elements.
- `0x3aae020`: the source that compiled this body has another name than #115 for tuple variant VoteGlobalAction::UserCanLiquidate with 2 elements.
- `0x3ab26e0`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::SetL1HashAdditionalRequirements with 1 element.
- `0x3ab3dd0`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::SetEvmBlockDuration with 2 elements.
- `0x3ab5cc0`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::SetCoreWriterActionEnabled with 3 elements.
- `0x3abbbc0`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::ModifyCStakingPeriods with 2 elements.
- `0x3ac45d0`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::SetEvmBlockDuration with 2 elements.
- `0x3acd410`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::ModifyNonCirculatingSupply with 3 elements.
- `0x3ad3740`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::SetHip3BackstopLiquidatorParams with 4 elements.
- `0x3adac40`: the source that compiled this body has another name than #115 for struct variant SetBole::BackstopLiquidatorTokenParams with 4 elements.
- `0x3adce50`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::SetOutcomeFeeScale with 1 element.
- `0x3ae14d0`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::HaltPerpTrading with 2 elements.
- `0x3ae2330`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::ModifyCStakingChangeSignerDelays with 2 elements.
- `0x3ae9dc0`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::ModifyCStakingChangeSignerDelays with 2 elements.
- `0x3aec490`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::SetOutcomeConstants with 8 elements.
- `0x3aedac0`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::SetReserveAccumulator with 3 elements.
- `0x3af3480`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::SetHip3BackstopLiquidatorParams with 4 elements.
- `0x3af97f0`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::SetEvmPrecompileEnabled with 2 elements.
- `0x3afd390`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::SetHardPolicy with 3 elements.
- `0x3afe5e0`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::SetCoreWriterActionEnabled with 3 elements.
- `0x3b005a0`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::HaltPerpTrading with 2 elements.
- `0x3b00fc0`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::SetFinishedDepositVotePruneDuration with 1 element.
- `0x3b12c00`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::SetOutcomeConstants with 8 elements.
- `0x3b1da40`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::ModifyReferrer with 3 elements.
- `0x3b25960`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::UnjailSigner with 1 element.
- `0x3b53c90`: wrong instance: the compiled body belongs to 0x21d4680, and #115 has another function behind a call here (RE-001-node115-operand-content-audit, reuse.tsv).
- `0x3b53e40`: wrong instance: the compiled body belongs to 0x21d4830, and #115 has another function behind a call here (RE-001-node115-operand-content-audit, reuse.tsv).
- `0x3b54110`: wrong instance: the compiled body belongs to 0x21d4830, and #115 has another function behind a call here (RE-001-node115-operand-content-audit, reuse.tsv).
- `0x3b54280`: wrong instance: the compiled body belongs to 0x21d4680, and #115 has another function behind a call here (RE-001-node115-operand-content-audit, reuse.tsv).
- `0x3b64930`: wrong instance: the compiled body belongs to 0x18a66f0, and #115 has another function behind a call here (RE-001-node115-operand-content-audit, reuse.tsv).
- `0x3bdf2e0`: wrong instance: the compiled body belongs to 0x23c3080, and #115 has another function behind a call here (RE-001-node115-operand-content-audit, reuse.tsv).
- `0x3bdf780`: wrong instance: the compiled body belongs to 0x23c3270, and #115 has another function behind a call here (RE-001-node115-operand-content-audit, reuse.tsv).
- `0x3d26a80`: wrong instance: the compiled body belongs to 0x5b5c100, and #115 has another function behind a call here (RE-001-node115-operand-content-audit, reuse.tsv).
- `0x3f418a0`: wrong instance: the compiled body belongs to 0x18a66f0, and #115 has another function behind a call here (RE-001-node115-operand-content-audit, reuse.tsv).
- `0x421ab40`: wrong instance: the compiled body belongs to 0x24a5c50, and #115 has another text or object here (RE-001-node115-operand-content-audit, reuse.tsv).
- `0x4220170`: wrong instance: the reused body of 0x28bb280 has another text or table at +40, +76.

## Predictions that named another form of the callee

The first run refuted calls to `Template::clone` and `VoteGlobalAction::clone` here. #115 holds several compiled forms of these derived functions, and
the only form known by name was not the one called. The forms that are called are registered too, from packets that keep the name
in another place. `instances.json` lists them with that place, and `--check` reads it again. Such a name predicts no address any
more; the fields are read, with the check `instance`.

5 fields carry the check `instance`: 2 by a window whose own symbol names the function, 3 by a hand-named window (0x3d17fc0+2895 to 0x3d21090, 0x3d280b0+1333 to 0x3d272f0, 0x3d280b0+2475 to 0x3d272f0).

What #115 itself shows for the hand-named windows (compared on 2026-12-25, instruction by instruction):

- `Template::clone`: the seven registered forms 0x2938770, 0x2ce1160, 0x3d272f0, 0x5206760, 0x54302f0, 0x566dbe0 and 0x5b5c4f0 have 1,070 bytes
  and the same instructions, so every offset and stride agrees. Only five targets differ, and each is a pair: the clones of the
  B-tree map (1,289 bytes, same instructions) and of the deque (905, same), the drops of two byte buffers (48, same bytes) and of
  `UnvalidatedTemplateRole` (107, same bytes), and two copies of one alloc source Location (same path, line 306, column 46).
- `VoteGlobalAction::clone`: 0x3d21090 (4,652 bytes) is not byte-equal to the other forms (0x5b5a120, 4,664; 0x2936420, 0x5102db0 and 0x542ddb0, 4,647).
  All five use exactly the same set of field offsets, begin with the same comparisons, call `memcpy` five times and
  0x141e750 22 times, and call the clones of the same members (`CValidatorAction`, `SetBole`, `TokenChange`, `VaultChange`,
  `ValidatorL1VoteAction`, `OutcomeDeployOperation` and others). They differ in register and stack use and in what was inlined.

## Copies whose callees differ

31 windows reuse the compiled body of another window although a function they call has other code there. The body is the same
and the owner's decision counts such copies, but the instance that was compiled is not the one in #115. No text or table differs.
Window and source window:

0x3664810 (0x286ee50), 0x3664f90 (0x286e6e0), 0x36766f0 (0x23cb720), 0x36a8550 (0x28c25c0), 0x36a9460 (0x36a77e0), 0x36aa1d0 (0x28c6300), 0x36aa580 (0x28c5ee0), 0x36ad4e0 (0x2d43980), 0x36ad790 (0x2d43c30), 0x36adc90 (0x2d43420), 0x3b56ed0 (0x57cb780), 0x3b57150 (0x57cb780), 0x3b5c720 (0x28fc560), 0x3b5d0a0 (0x28fbc00), 0x3b5da00 (0x28fbc00), 0x3b83a80 (0x5ab9bc0), 0x3be2d80 (0x2892b80), 0x3be35f0 (0x2893510), 0x3c22880 (0x2918750), 0x3c23740 (0x291abc0), 0x3c25ac0 (0x51a58f0), 0x3c26000 (0x291df40), 0x3c27290 (0x2d44ef0), 0x3c27690 (0x2d45bd0), 0x3d1d8f0 (0x5b55710), 0x3d38c00 (0x5b6def0), 0x3f3a380 (0x3d58190), 0x4215940 (0x518e0e0), 0x4215bd0 (0x518da80), 0x421b4a0 (0x2d3bd10), 0x421b980 (0x2d3bfc0).

**Correction.** The list above is not complete. `RE-001-node115-operand-content-audit` finds a callee with another body in 44 windows of this
slice. 9 of them name their own compiled function, whose callees were never compared with #115. All 44 are filled, but the compiled
instance is not proven to be the one of #115; they stay open. `RE-010-i3912-action-wire-right-callees-relocations-final/callees-differ.tsv` lists them.

## Limits

- "nothing else" means that no name, constant, table or equal body in the evidence supports the destination beyond its type. A
  source of another instance passes unless a name, a constant or a text gives it away. Before the selection, every window that shares
  its compiled body with another one was compared with it: texts, tables and type names. Every struct, enum and variant name that a
  filled field reaches was also looked up in the sources that the compiled body comes from; windows whose source has another name
  are left out above. A wrong text without such a name, in a body used only once, would not be found by this.
- 25 fields point to a serde_json source line of another release (`read.rs` 597 in the build, 570 in #115), a known difference.
- A jump table without a bounds check in the code is checked by its leading entries only.
- The callee bodies, the data behind the operands and the unwind records are not compared here, and no gate is changed.
- `witnesses.json` and `previous.json` hold the registry as it was at the selection; `--check` does not depend on later changes.

## Reproduce

```sh
P=research/work-items/RE-010-i3912-action-wire-d-relocations-final
python3 $P/rebuild.py --check --self-test
python3 -m unittest tests.test_action_wire_relocations_final_115
```
