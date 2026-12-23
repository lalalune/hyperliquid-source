# RE-010 #3919 · Which node #115 functions belong to exchange?

Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
Partial: 26 functions and 178 candidates are undecided, so `total_function_windows` stays null and
the identity gate stays false.

## Result

Rerun on 2026-12-22 (after rule 11):

| State | Functions | Bytes | Already compared |
| --- | ---: | ---: | ---: |
| owned, own source Location | 35 | 390,091 | 0 |
| owned, reviewed first-party window | 952 | 1,331,336 | 952 |
| owned, type proved by the owner table (rule 6) | 41 | 516,797 | 9 (48,222 B) |
| owned, derived map visitor of `Exchange` (rule 8) | 5 | 338,954 | 0 |
| owned, loads an exchange message no other code loads (rule 10) | 9 | 20,251 | 0 |
| owned, loads its own question, outcome or template message (rule 11) | 11 | 18,712 | 0 |
| **owned, total** | **1,053** | **2,616,141** | **961 (1,379,558 B)** |
| open, only a source line that is inlined in many functions | 26 | 67,904 | 0 |
| not exchange: only shared exchange lines, plus specific Locations of one other component (rule 5) | 13 | 127,334 | 0 |

[inventory.tsv](inventory.tsv) lists all 1,092 rows. 1,053 functions is a lower bound for the component.
"Reviewed window" counts every registry window with component exchange and no dependency tag, including
exact and differing-callee copies (xcopy, dcopy), so it is larger than the catalogue component row. It grew from 747
because 79 derived decoders of exchange types moved to exchange (75ffd283bf, RE-001-node115-function-owners
exchange_moves.py) and because new windows landed. Of the 92 uncompared owned functions (1,236,583 B), 32 (468,575 B) are
type-proved, mostly the exchange state decoders.
Earlier on 2026-12-22: 14 exact-copy windows (xcopy, 5,572 B, for example 0x1885bd0 and 0x18a2200) moved to
component node-runtime with dependency rust-core, the owner of the bodies they copy, so they left the reviewed-window
row. Windows registered since then moved functions from the candidates and the uncompared rows into the compared ones.
[candidates.tsv](candidates.tsv) lists 199 more uncompared functions (458,606 B) whose every direct caller is owned.
They are leads, not members. Nine of them (67,566 B) have Locations seen in at most three functions, and those
name one other component each (risk 2, vaults 2, bridge 2, evm, l1-shared, node-runtime): by rule 5 they are that
components own functions, not exchange leads. Column specific_location_owners lists them.
Rule 7 takes out 17 candidates (163,207 B) that the owner table proves for another owner: risk 6, l1-shared 4,
bridge 2, fees 2, vaults 2, node-runtime 1 (column proved_owner; 8 of them are also among the nine above).
Rule 9 takes out 3 candidates (405 B; it took out 24, 4,110 B, before most of them got windows) whose body is
the rmp_serde function `SeqAccess::next_element` (column dependency_specialization): within the first 14 instructions the
function loads the u32 count of elements left from [rsi+8], returns None at zero, stores count-1 back and passes the
Deserializer pointer [rsi] on. That is generic rmp_serde code instantiated for an exchange element type, a dependency
(vendored-crates), not first-party exchange code. Control: all 289 registered windows with this body carry dependency
vendored-crates (exchange 30, foundation 253, risk 6), after 16e9db683b tagged the last three untagged ones
(0x18bb8b0, 0x3041e40, 0x488f670, which this packet counted as owned before). Rules 10 and 11 own twenty functions
before the candidate list is built; 178 candidates (281,995 B) are left undecided.

Nine type-proved functions have a window under another owner: 0x1864ff0 (dex-registry), and 0x19d6150, 0x1f28d90,
0x2090cc0, 0x30865f0, 0x3a1b0b0, 0x3feea40, 0x40fa5e0 and 0x493b470 (vendored-crates tag). 0x1f28d90
(UnvalidatedNamedOutcomeTemplateInstance) and 0x2090cc0 / 0x3a1b0b0 (RawRateCurve) were among the 79 decoders moved to
exchange in 75ffd283bf; 6fb624844a (RE-010 #3912 action decoders) registered them again as action-wire with the
vendored-crates tag. The two packets disagree on who owns derived decoders of exchange types inside action payloads;
this packet does not move them back. The rest are not among the rows of proposed-moves.tsv that the owner
packet applied, so their windows are left as registered.

## Rule

1. A function whose panic Locations name `l1/src/exchange/` is owned, unless rule 2 or 3 applies.
2. It stays open when it also names a component that depends on exchange in `research/components.json`
   (abci, action-dispatch, consensus, node-runtime, staking, vaults). Exchange code can be inlined there. The
   dependency list is a planning map, so this is an inference.
3. Exchange code is compiled three times. A source line present in more than three functions is therefore an inlined
   helper, and a function that has no other exchange line stays open. Five lines qualify: `exchange.rs:607`,
   `impl_abstraction.rs:279` and `impl_outcome.rs:355` (16 functions each), `impl_trading.rs:401` and
   `stake_requirement.rs:5` (6 each). All ten functions open under rule 2 have only `exchange.rs:607`.
4. A reviewed first-party exchange window is owned. Dependency-tagged windows are not.
5. An open function whose exchange Locations are all shared lines (rule 3), and which has Locations seen in at most
   three functions that name another component, belongs to that component. Those lines are its own code: they
   pass the same per-copy test that rule 3 applies to exchange lines. All 13 such functions name exactly one other
   component. Four name `node/src` (node-runtime), a separate crate above `l1`, so `l1` exchange code cannot
   contain them; six name `l1/src/abci/engine.rs` and three name `l1/src/evm/hyper_evm.rs:120`. abci, evm and
   exchange are modules of one crate (`l1`), so for those nine the rule is an inference, not a crate boundary.
   Rule 5 removes them from the exchange count; it does not register them anywhere.

6. A function that [RE-001-node115-function-owners](../RE-001-node115-function-owners/README.md) owners.tsv.gz puts in
   class proved with owner exchange (rules own-type, registered-component, own-location there), and that rules 1 to 5 did
   not decide, is owned. Column type_owner_evidence gives that packet's rule and evidence. Most are decoders of
   exchange types, which hold no panic Location of their own. The owner packet's hold-out for own-type agrees with
   first-party labels in 1,278 / 1,278; this packet does not retest it.
7. A candidate (below) that owners.tsv.gz puts in class proved with an owner other than exchange is that owner's
   code and is not an exchange lead. Calls from exchange alone do not make a function exchange code.
8. A function is the derived map visitor of `Exchange`, and owned, when every caller is a rule-6 function that loads
   `struct Exchange with 59 elements` (directly or through a RELATIVE slot) and it loads at least 50 distinct field
   names out of one copy of the `Exchange` field-name block (`locus`, `perp_dexs`, `spot_books`, ... back to back in
   .rodata). Five functions qualify, one per `Exchange` deserializer (two serde_json, three rmp_serde): 0x1d7f620 and
   0x3efb050 (56 names each), 0x1850600 and 0x2fd7260 (56), 0x4827e70 (55). Each has exactly one caller. The owner
   table lists them as library-location leads of serde_json or rmp_serde, because the inlined MapAccess code carries
   those crates' Locations. The field matching is derive output for `Exchange`, and derived code of a first-party type
   is that type's owner's code (as in the 79 moves of 75ffd283bf). Whether rustc named the symbol after the derive
   visitor or after the library function it was inlined into cannot be read from the stripped binary (inference).

10. A candidate is owned when it loads a message string that owned functions also load and that no function outside
   the owned ones and the candidates loads. A message here is a .rodata target whose first 16 bytes are printable and
   contain a space; field-name blocks (names back to back, no space) do not count. One pass: functions the nine call
   are not re-examined. Nine functions qualify, 20,251 B, column evidence lists the shared targets. All nine share
   `question limit exceeded` (0x7bb293), six also `active question limit exceeded` (0x7bb275), with `0x3c08a60`.
   That anchor is owned by its registered window (RE-010-i3919-question-result-handoff); its only users are the GOT
   slots 0x64e7df8 / 0x64e7e00, loaded by `0x55d6ab0` and `0x55d6d60` (owned) and by their low copy `0x2c5d0f0`.
   The nine are three copies each of three outcome bodies (3,419 / 3,154 / 3,154 B, 1,919 B x3, 1,589 B x3), which
   matches exchange code being compiled three times (rule 3). A first draft that allowed the space anywhere in the
   first 200 bytes also took `0x37bb4f0`, whose target 0x79c5cc is a field-name block that only runs into
   `struct Reserve`; the 16-byte limit leaves it a candidate.

11. A candidate is owned when it loads a message that names a question, an outcome or a template (the word starts in
   the first 24 bytes of the target, and the first 16 bytes hold a space), and when every function that loads that
   message is owned, a candidate, or of the same code shape as the candidate. The rule repeats until it owns nothing more,
   since owning a function can make its callees candidates. Shape: the instruction text with external branch targets
   and rip displacements masked. The word list is a reviewed choice: questions, outcomes and templates are exchange
   types by rule 6 (`OutcomeSpec`, `QuestionSpec`, `Template`, `TemplateRole`, ...). Eleven functions (18,712 B) qualify;
   column type_owner_evidence lists each message:
   - 0x2c5be90, 0x55d46f0 and 0x55d5540 (3,658 B each, one shape), the question-settlement checks that PR 15687
     emulated. Each loads its own copy of `question settlement must include all remaining outcomes`,
     `question settlement must have a winner`, `question outcomes must be settled to exactly 0 or 1`,
     `invalid question settlement fraction` and `invalid question settlement outcome`.
   - 0x3c098e0 (`duplicate question`) and 0x3c0a790 (`duplicate standalone outcome`), next to the registered
     exchange window 0x3c0a360 (outcome duplicate name check).
   - Template registration: 0x448d7b0, 0x448df70, 0x448e3b0, 0x448e890, 0x448ec10 and 0x4492f10 (`template is not
     a question template`, `template already registered`, `template is not a standalone outcome template`,
     `parent template is not a question template`, `unused template keyword`). These exist once although
     the handlers that call them exist three times. That does not argue against exchange: 0x448df70 calls the outcome
     name template expander 0x4491460 and 0x448e890 calls the name length check 0x4491be0, both single-copy and both
     registered to exchange by 6a3351e493 (RE-007-i3916-outcome-name-templates, every caller chain ends in
     impl_outcome_deploy.rs handlers).
   0x448e650 loads `named outcome template does not have the question template` too, but its caller 0x37c16f0 is not
   owned, so it stays a candidate. Negative results of drafts: allowing the word anywhere in the first 60 bytes also
   took 0x369a480, whose `native oracle px` only runs into `struct MainAgentSettledQuestions`; it stays a
   candidate. A plain copy rule (candidate with the shape of an owned function, no non-owned function of that shape)
   owns nothing: no candidate shares a shape with an owned function.

Callers are taken from direct calls, jumps, address loads and GOT slots. Functions that a data pointer reaches are
left out of the candidates, because their callers are not all visible. Address order is not used.

## Corrected owners

Four windows named another component while their only evidence of a source file is exchange. Three of them
(`0x2c58c70`, `0x560fa10`, `0x560ff80`) were moved to exchange independently in `bbb4b1cf3f` by
[RE-001-node115-function-owners](../RE-001-node115-function-owners/README.md). That packet left `0x2c71250` as a
lead because it also cites `qtys/mod.rs`, which belongs to assets. Assets is below exchange, so under rule 2 this
packet moves `0x2c71250` to exchange. Ids stay, because other packets cite them. No bytes are added to the node total.

| Window | Bytes | Was | Exchange Location |
| --- | ---: | --- | --- |
| `0x2c58c70` | 1,761 | staking | `stake_requirement.rs:64` |
| `0x2c71250` | 3,157 | action-dispatch | `end_block.rs:194` (plus `qtys/mod.rs:835`) |
| `0x560fa10` | 1,381 | action-dispatch | `impl_user.rs:195` |
| `0x560ff80` | 1,405 | action-dispatch | `impl_user.rs:195` |

`0x2c77640`, the third function with `impl_user.rs:195`, was already registered to exchange.

## Other observations

- The [earlier inventory](../RE-010-node115-exchange-mapped-inventory/README.md) counts 792 functions. Of the 151
  it includes only by address order, 123 have no exchange evidence here, 21 are candidates and 7 are reviewed.
  Of the 146 it includes only because a source crate cites them, the counts are 127, 16 and 3. Its 792 must not be
  used as the size of the component.
- `end_block.rs:194` is in `0x2c71250` (3,157 B, compared) and in `0x5601e50` and `0x5605ee0` (16,518 and 16,136 B,
  uncompared). I infer that the last two contain the block-end caller inlined.

## Reproduce

```sh
python3 research/work-items/RE-010-i3919-exchange-owned-inventory/inventory.py --check
python3 tools/run_tests.py --only tests/test_exchange_owned_inventory_115.py
```

Needs Capstone 5.0.7. Without `--check` the script rewrites both tables from the live registry. Output is in
[offline.log](offline.log).

## Open shared-line functions (observations)

The 26 open functions carry only shared exchange lines and lower modules (`dex_registry`, `books`, `spot_meta`).
None has a specific Location, so Locations cannot decide them.

- 12 cite `impl_abstraction.rs:279` and `dex_registry/clearinghouses.rs:11`. At `0x2c3c422` the Location is passed
  in r9 to `0x2a88380`, so line 279 is a `#[track_caller]` call inlined from an exchange helper
  ([RE-001-node115-loc-edge-2c3c422](../RE-001-node115-loc-edge-2c3c422/README.md)). Their callers are action-dispatch
  and action-wire wrappers (`0x25bfd90` adds 0x7c0 to its exchange argument, then calls `0x2c2cf50`), exchange
  functions, and two risk functions `0x22e7620` and `0x22e7ad0` (`spot_clearinghouse/cl_trait.rs:626`) that call
  `0x2c3a5e0` and `0x2c3b470`. A risk caller suggests a trait implementation or a generic instantiated for an
  exchange type. That is an inference.
- 6 cite `impl_trading.rs:401` and are called by the order batches `0x2c28f20`, `0x5561980` and `0x55650b0` and
  by dex-registry and assets leads.
- 7 cite `impl_outcome.rs:355`. Their callers are outcome functions (`0x2c5fa80`, `0x55db650`, `0x55dc2b0`) and
  std or dex-registry leads. `0x4fcb590` cites only `exchange.rs:607`.

Callers come from the same graph as the candidates; owners of callers are from
[RE-001-node115-function-owners](../RE-001-node115-function-owners/README.md).

## Next

Decide the 26 shared-line functions from what their bodies do: match one of each family (handlers, trading,
outcome) and read the type it works on. Then decide the 178 remaining candidates the same way.
