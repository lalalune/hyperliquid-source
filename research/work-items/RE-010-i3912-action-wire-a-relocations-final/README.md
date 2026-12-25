# RE-010 #3912: the last relocation fields of the action-wire windows, slice a of a to h

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and
never run. Method and rules: `RE-001-node115-relocation-engine/README.md`; `rebuild.py` calls that engine.

## Question

The registered first-party action-wire windows from 0x1400000 to 0x24a47c0 equal #115 outside their relocation fields. Where does each
field go, is that destination right for its type, and can the windows be filled?

## Result

| | |
| --- | ---: |
| windows, bytes | 483, 792,967 |
| raw-equal bytes before and after | 737,976, 792,967 |
| raw-equal windows after | 483 |
| fields filled, of 14,900 | 14,900 |
| **predicted without reading the field, all confirmed** | **413** |
| **only read from #115** | **14,487** |
| of these, supported by nothing but operand and destination type | 12,003 |

Almost all destinations are therefore read from #115 and not rebuilt, under the owner's decision of 2026-12-17. Every one was
decoded from its instruction and is valid for its type: calls and code pointers reach the start of a function or a `.plt` stub, GOT
fields a relocated slot, jump tables instructions of the window. No byte outside a relocation field changed.

| prediction rule | fields | | read fields also supported by | fields |
| --- | ---: | --- | --- | ---: |
| `got-import` | 2 | | body | 1 |
| `got-peer-symbol` | 2 | | constant | 1,163 |
| `got-window-symbol` | 9 | | constant of another release | 26 |
| `jump-table` | 224 | | nothing else | 12,003 |
| `unique-constant` | 176 | | peer | 1,071 |
|  |  | | table | 223 |

| destination | fields |
| --- | ---: |
| .data | 4 |
| .data.rel.ro | 2,635 |
| .rodata | 1,799 |
| function | 6,709 |
| got function | 2,704 |
| got import | 450 |
| jump table | 446 |
| plt | 153 |

## Windows left out

These rows are not changed; their field bytes stay open until a body with the right content is compiled.

- `0x14651b0`: wrong instance: the reused body of 0x292c970 has another text at +14.
- `0x18277e0`: wrong type name: the compiled source reads a struct Cancel, #115 a struct DelayedActionId (+163, +205).
- `0x212b210`: the source that compiled this body has another name than #115 for tuple variant VoteGlobalAction::QuarantineUser with 2 elements.
- `0x212b7d0`: the source that compiled this body has another name than #115 for tuple variant VoteGlobalAction::ModifyBroadcaster with 2 elements.
- `0x212c050`: the source that compiled this body has another name than #115 for tuple variant VoteGlobalAction::DeployGasAuctionChange with 2 elements.
- `0x212c2e0`: the source that compiled this body has another name than #115 for tuple variant VoteGlobalAction::CancelUserOrders with 2 elements.
- `0x212ca20`: the source that compiled this body has another name than #115 for tuple variant VoteGlobalAction::CancelUserOrders with 2 elements.
- `0x212d160`: the source that compiled this body has another name than #115 for tuple variant VoteGlobalAction::ModifyBroadcaster with 2 elements.
- `0x212d850`: the source that compiled this body has another name than #115 for tuple variant VoteGlobalAction::DisableNodeIp with 2 elements.
- `0x212dc10`: the source that compiled this body has another name than #115 for tuple variant VoteGlobalAction::UserCanLiquidate with 2 elements.
- `0x212e640`: the source that compiled this body has another name than #115 for tuple variant VoteGlobalAction::SetMaxOiPerSecond with 2 elements.
- `0x212ea70`: the source that compiled this body has another name than #115 for tuple variant VoteGlobalAction::UserIsUnrewarded with 2 elements.
- `0x212ed50`: the source that compiled this body has another name than #115 for tuple variant VoteGlobalAction::DisableCValidator with 2 elements.
- `0x212f030`: the source that compiled this body has another name than #115 for tuple variant VoteGlobalAction::QuarantineUser with 2 elements.
- `0x212fd70`: the source that compiled this body has another name than #115 for tuple variant VoteGlobalAction::DeployGasAuctionChange with 2 elements.
- `0x2130130`: the source that compiled this body has another name than #115 for tuple variant VoteGlobalAction::UserCanLiquidate with 2 elements.
- `0x21308b0`: the source that compiled this body has another name than #115 for tuple variant VoteGlobalAction::DisableNodeIp with 2 elements.
- `0x2130b40`: the source that compiled this body has another name than #115 for tuple variant VoteGlobalAction::UserIsUnrewarded with 2 elements.
- `0x2130f50`: the source that compiled this body has another name than #115 for tuple variant VoteGlobalAction::DisableCValidator with 2 elements.
- `0x2137f70`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::SetPerpDexOpenInterestCap with 2 elements.
- `0x213c790`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::SetEvmPrecompileEnabled with 2 elements.
- `0x213d190`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::SetPerpDexDailyPxRange with 2 elements.
- `0x21489c0`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::SetHardPolicy with 3 elements.
- `0x214a360`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::SetEvmBlockDuration with 2 elements.
- `0x214be50`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::HaltPerpTrading with 2 elements.
- `0x214c870`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::SetPerpDexDailyPxRange with 2 elements.
- `0x21523b0`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::UnjailSigner with 1 element.
- `0x215f7e0`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::SetL1HashAdditionalRequirements with 1 element.
- `0x2163480`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::SetOutcomeFeeScale with 1 element.
- `0x2165860`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::SetHip3BackstopLiquidatorParams with 4 elements.
- `0x2168070`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::SetEvmBlockDuration with 2 elements.
- `0x2170a50`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::SetPerpDexMaxNUsersWithPositions with 2 elements.
- `0x2178580`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::SetReserveAccumulator with 3 elements.
- `0x217a600`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::SetReserveAccumulator with 3 elements.
- `0x217c710`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::ModifyNonCirculatingSupply with 3 elements.
- `0x217fa30`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::ModifyCStakingPeriods with 2 elements.
- `0x2180310`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::ModifyCStakingChangeSignerDelays with 2 elements.
- `0x2182850`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::SetPerpDexOpenInterestCap with 2 elements.
- `0x2183730`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::SetPerpDexOpenInterestSzCapPerPerp with 2 elements.
- `0x21842c0`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::ModifyReferrer with 3 elements.
- `0x2186d50`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::ModifyCStakingChangeSignerDelays with 2 elements.
- `0x2188c50`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::SetPerpDexTransferLimits with 3 elements.
- `0x218f400`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::SetOutcomeConstants with 8 elements.
- `0x21925e0`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::SetPerpDexMaxNUsersWithPositions with 2 elements.
- `0x2198050`: the source that compiled this body has another name than #115 for struct variant SetBole::BackstopLiquidatorTokenParams with 4 elements.
- `0x219ce50`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::SetCoreWriterActionEnabled with 3 elements.
- `0x21a8300`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::SetOutcomeConstants with 8 elements.
- `0x21ae570`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::SetPerpDexTransferLimits with 3 elements.
- `0x21b0f30`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::HaltPerpTrading with 2 elements.
- `0x21bc3a0`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::SetHip3BackstopLiquidatorParams with 4 elements.
- `0x21bd1e0`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::SetCoreWriterActionEnabled with 3 elements.
- `0x21bdda0`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::ModifyReferrer with 3 elements.
- `0x21befe0`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::SetFinishedDepositVotePruneDuration with 1 element.
- `0x21bf9f0`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::SetHardPolicy with 3 elements.
- `0x21c4fb0`: the source that compiled this body has another name than #115 for struct variant VoteGlobalAction::SetPerpDexOpenInterestSzCapPerPerp with 2 elements.
- `0x2415210`: wrong instance: the reused body of 0x28bb280 has another text or table at +40, +76.

## Copies whose callees differ

4 windows reuse the compiled body of another window although a function they call has other code there. The body is the same
and the owner's decision counts such copies, but the instance that was compiled is not the one in #115. No text or table differs.
Window and source window:

0x18edd30 (0x31ed0f0), 0x1c5df90 (0x3d59cc0), 0x230d620 (0x18a3bd0), 0x241b550 (0x4220900).

**Correction.** The list above is not complete. `RE-001-node115-operand-content-audit` finds a callee with another body in 5 windows of this
slice. 1 of them name their own compiled function, whose callees were never compared with #115. All 5 are filled, but the compiled
instance is not proven to be the one of #115; they stay open. `RE-010-i3912-action-wire-right-callees-relocations-final/callees-differ.tsv` lists them.

## Limits

- "nothing else" means that no name, constant, table or equal body in the evidence supports the destination beyond its type. A
  source of another instance passes unless a name, a constant or a text gives it away. Before the selection, every window that shares
  its compiled body with another one was compared with it: texts, tables and type names. Every struct, enum and variant name that a
  filled field reaches was also looked up in the sources that the compiled body comes from; windows whose source has another name
  are left out above. A wrong text without such a name, in a body used only once, would not be found by this.
- 26 fields point to a serde_json source line of another release (`read.rs` 597 in the build, 570 in #115), a known difference.
- A jump table without a bounds check in the code is checked by its leading entries only.
- The callee bodies, the data behind the operands and the unwind records are not compared here, and no gate is changed.
- `witnesses.json` and `previous.json` hold the registry as it was at the selection; `--check` does not depend on later changes.

## Reproduce

```sh
P=research/work-items/RE-010-i3912-action-wire-a-relocations-final
python3 $P/rebuild.py --check --self-test
python3 -m unittest tests.test_action_wire_relocations_final_115
```
