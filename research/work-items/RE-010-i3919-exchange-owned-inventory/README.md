# RE-010 #3919 · Which node #115 functions belong to exchange?

Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
Every row is decided. The owned rows give the exchange denominator: 1,337 functions (3,104,028 B), recorded as
`total_function_windows` in research/progress.json (rule 19). 43 functions (165,251 B) that call owned exchange code
from outside the rows and candidates have no single owner by their callers, their own Locations or the owner table
([boundary.tsv](boundary.tsv), rules 17 and 18). None of them loads an exchange Location, so they are not counted
for exchange, in the way the node-runtime inventory leaves its open rows out (rule 19). The identity gate stays false:
192 owned functions (1,102,664 B) are still uncompared. Rule 18 shows that three lending bodies listed
in issue 3919 (0x2c62820, 0x55e16d0, 0x5491190) are proved l1-shared (`bole/user_state.rs:239`) by
RE-001-node115-function-owners, not exchange.

## Result

Rerun on 2026-12-24 (denominator refresh after other packets registered windows), main 61d9bc696c:

| State | Functions | Bytes | Already compared |
| --- | ---: | ---: | ---: |
| owned, own source Location | 34 | 388,799 | 0 |
| owned, reviewed first-party window | 1,136 | 1,933,066 | 1,136 |
| owned, type proved by the owner table (rule 6) | 13 | 120,735 | 9 (68,298 B) |
| owned, derived map visitor of `Exchange` (rule 8) | 5 | 338,954 | 0 |
| owned, loads an exchange message no other code loads (rule 10) | 9 | 20,251 | 0 |
| owned, loads its own question, outcome or template message (rule 11) | 10 | 17,895 | 0 |
| owned, every caller owned and the body shows first-party code (rule 12) | 111 | 238,235 | 0 |
| owned, shared exchange line and every caller owned or an exchange generic (rule 13) | 5 | 21,621 | 0 |
| owned, instance of one generic exchange frame (rule 14) | 12 | 20,804 | 0 |
| owned, whole code copies of a two-instance generic (rule 15) | 2 | 3,668 | 0 |
| **owned, total** | **1,337** | **3,104,028** | **1,145 (2,001,364 B)** |
| open, only a source line that is inlined in many functions | 0 | 0 | 0 |
| not exchange: only another component's code reaches it (rule 16) | 3 | 14,538 | 0 |
| not exchange: only shared exchange lines, plus specific Locations of one other component (rule 5) | 13 | 127,334 | 2 (4,280 B) |

[inventory.tsv](inventory.tsv) lists all 1,353 rows. 1,337 functions are the denominator (rule 19).
"Reviewed window" counts every registry window with component exchange and no dependency tag, including
exact and differing-callee copies (xcopy, dcopy), so it is larger than the catalogue component row.
Of the 192 uncompared owned functions (1,102,664 B), 4 (52,437 B) are type-proved; the five derived map visitors of `Exchange` (rule 8, 338,954 B) are the largest open group.
[candidates.tsv](candidates.tsv) lists the 70 functions (145,218 B) whose every direct caller is owned and that no rule
owns. Column decision says what each one is: other-component (12, 85,089 B; rule 5 names another component in 9 of
them and rule 7 proves another owner for 11, 72,090 B, so some rows have both), dependency-generic (52, 47,231 B,
rule 12) or closure-of-caller (6, 12,898 B, rule 14). None of them is counted for exchange.

Differences from the 2026-12-23 refresh (main a0a251a5ac), all from windows other packets registered meanwhile, plus one
rule fix. Owned stays 1,337 (-4,075 B); compared 1,104 -> 1,145 (1,681,893 -> 2,001,364 B). 23 owned rows got windows
(299,051 B), most of them the seven readers of `Exchange` (RE-010-node115-exchange-readers) and the `Locus` readers they call.
20 rows (27,787 B) left: they are now windows of other components (staking 0x3c36ba0; action-wire 0x2c9de10; assets 0x51fb4a0,
0x5960e20; risk 0x5b00ae0; orderbook 0x2415580; foundation 0x4229fe0; seven dependency-tagged foundation or dex-registry
windows) or no longer have only owned callers (0x38b9f40, 0x50feba0). 20 rows (23,712 B) came in: 19 new exchange windows
(among them 0x4d7b9d0, 0x275b160 and 0x3673a10, whose shards were listed in the registry on 2026-12-24, and the
ReserveAccumulator serializers 0x2d22660 and 0x58de770 moved from l1-shared) and the rule 12 row 0x2d21c80.
Rule fix: rule 8 required the callers of a derived map visitor to be unregistered rule-6 functions; once the readers
0x199ce60, 0x32caf70, 0x49da420, 0x1f2bd40 and 0x40908e0 got windows, the five visitors fell to rule 10. Rule 8 now
takes every rule-6 function as caller evidence, registered or not; the five rows are again rule 8 (338,954 B).
Boundary rows 140 -> 123, open 51 -> 43 (165,251 B).

Differences from the rule 19 run (main ef454c50bb), all from windows other packets registered meanwhile: owned 1,335 -> 1,337
(+3,687 B). Nine reviewed rows are new (pretty JSON writers 0x275af60, 0x3c0ab30, 0x4d7b7d0, 0x420f0c0, 0x4d6ae30, 0x4d6b160
and 0x3699410, 0x369a3d0, 0x369b360); six 20-byte exact copies (0x29e1890, 0x29e4e60, 0x29e6680, 0x29e74a0, 0x29e9c60,
0x29ea660) are now dcopy windows of info-api and leave the rows. Rule 12 rows 0x58f6d70 and 0x58f73d0 are now orderbook
windows and 0x246b5e0 a foundation (rust-alloc) window, so they leave; 0x23e4c80 and 0x3c077a0 are new rule 12 rows.
Boundary rows 143 -> 140 (open 49 -> 51, 176,743 B): the three fees rows of rule 18 (0x2beafb0, 0x54c2af0, 0x54c4510) and
the risk row 0x448aa30 now have windows of the component the boundary decision named, and 0x2a48550 and 0x2a54310 (info-api
by caller chain) no longer call owned code; 0x2a84990, 0x55817e0 and 0x5581cb0 are new open rows (callers of the new
reviewed 0x369b360).

Differences from the rule 18 run (main 1f0bc1d972): 45 more owned rows (+44,791 B net), mostly windows registered with
component exchange meanwhile; four of the six rule 15 copies (0x2c6b3b0, 0x55f7e00, 0x55f8b70, 0x55f9290) now have
exchange windows; seven candidates got windows (0x52a7fc0 exchange, now a reviewed row; 0x1dcfff0 exchange with a dependency tag;
0x1ed4320 fees; 0x18bcb50, 0x4493ec0, 0x4ef4150, 0x51d3e30 foundation), 0x4653f00 and 0x5b00ae0 became rule 12 rows,
and four dependency-generic candidates are new; boundary
rows went from 149 to 143 (open from 48 to 49: 0x38cf7b0, 0x38d01e0, 0x55a03c0, 0x55a05d0 are new callers,
0x1e7f640 and 0x4490790 got windows, 0x2c80a40 is now info-api by its caller chain).

Differences from the rule 15-16 run (main df9ae0852a) other than rule 18: 36 owned functions are new rows (78,468 B; 34
with an exchange window registered on main meanwhile, and two more rule 12 rows, 0x235f5f0 and 0x44da080); six
type-proved rows and one rule 12 row (0x22304b0) got exchange windows; nine rule 12 rows that other packets registered
meanwhile leave the list (0x26c9440, 0x2d3ab40, 0x418d3e0, 0x52c9980 foundation; 0x22f6090, 0x50ea830 assets; 0x334d170
dex-registry; 0x3352840 staking; 0x52d8d30 exchange with the vendored-crates tag), and so do candidates and boundary
rows registered elsewhere (among them 0x1c14a50, 0x48b9160, 0x1e54850 and 0x40a9490, now assets).
0x1c1e610 joins the type-proved functions registered elsewhere with the vendored-crates tag.

Differences from the rule 14 run (main b51c0db947) other than rules 15 and 16: eleven owned functions got exchange
windows on main (0x1e64c80 and 0x40de060, type-proved before; 0x1f79e50, 0x40fc190, 0x4490a70, 0x53d2ff0, 0x53d4870,
0x547cd90, 0x560b9f0, 0x560c770, 0x5b743c0, new rows); 0x3d6fbe0 moved from dependency-generic to rule 12; seven
dependency-generic candidates are now registered and leave the list, and two (0x3d73d00, 0x4ef4150) join it.

Differences from the run before rule 14 (main 338034bd7c) other than rule 14 itself: four functions got exchange
windows on main (0x2c00460, 0x3c0ad30, 0x54ec710, 0x54eca90); 0x3ec45a0 and 0x3ec4d10 (rule 12 before) are now
registered to action-wire (node115-aw-imclone-3ec45a0, IndexMap<Question, QuestionSpec> clone), so this packet no
longer lists them; 0x2c36af0 (5,099 B, rule 12 before) is now a closure-of-caller of 0x2c343b0.

Before rules 12 and 13 (run of 2026-12-22, after rule 11) the packet had 1,053 owned (961 compared), 26 open and 178
undecided candidates (281,995 B). Rule 12 decides every candidate; rule 13 moves five open rows to owned.

Eight type-proved functions have a window under another owner with the vendored-crates tag: 0x19d6150, 0x1f28d90,
0x2090cc0, 0x30865f0, 0x3a1b0b0, 0x3feea40, 0x40fa5e0 and 0x493b470. (0x1864ff0, a ninth, has since been moved to
exchange by the dex-registry lead.) 0x1f28d90 (UnvalidatedNamedOutcomeTemplateInstance) and 0x2090cc0 / 0x3a1b0b0
(RawRateCurve) were among the 79 decoders moved to exchange in 75ffd283bf; 6fb624844a (RE-010 #3912 action decoders)
registered them again as action-wire with the vendored-crates tag. The two packets disagree on who owns derived
decoders of exchange types inside action payloads; this packet does not move them back.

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

12. A candidate (every direct caller owned; not decided by rules 5, 7 or 9) is owned when its body shows first-party
   code: it calls an owned function or a registered window without a dependency tag, or it holds a Location of a
   first-party component (foundation and assets lines count: they are helpers inlined into first-party code), or it
   loads a .rodata name that only owned functions and candidates load (16 printable bytes without a space, such as a
   derived field-name block). A candidate with none of these is decided dependency-generic: a std, serde, rayon or
   indexmap instantiation with no first-party trace. The rule repeats to a fixpoint together with rule 13, since owning
   a function makes its callees candidates. It follows the caller rule of the dex-registry inventory
   (RE-007-node115-dex-registry-function-inventory, rule 7), with one difference: a body that calls first-party code
   is owned even without a first-party Location, because Locations alone miss code such as 0x28b02b0 (6,137 B), the
   global-vote step that calls VoteGlobalAction eq and cmp, Votes::quorum and the vote deque search but holds only std
   Locations. Column type_owner_evidence gives the reason (calls, Location, literal).
   Known limits of the convention: (a) the registry tags generic glue inconsistently (exchange drop_in_place windows: 39
   untagged, 19 tagged), and a candidate that calls an untagged glue window is owned through it. (b) Some
   dependency-generic rows call only serde, rmp or serde_json functions and may be derived serializers of exchange types
   (for example 0x52a7fc0, 4,248 B). This repository counts those as first-party once a window proves the type; they
   would move to owned with that proof. (c) 0x369a480 (3,805 B) is owned here: it calls the owned 0x36a0200 and
   foundation and action-wire windows, and its Locations are shared assets and risk lines. Rule 11 does not own it.
   Negative results of drafts: with a literal of 4 printable bytes the rule owned 0x2cac4d0 on the std panic literal
   `assertion failed: iter.size_hint().0`; with 8 bytes it still did (the space is at byte 9). With 16 bytes it is
   dependency-generic. Before the fixpoint, one pass split the 179 undecided candidates 110 owned / 69 without evidence.

13. An open row (rule 3: its exchange Locations are all shared lines) whose every caller is owned, or is a registered
   exchange window with a dependency tag (a generic adapter that exchange code instantiated, such as 0x2706850,
   0x58683b0 and 0x5867d20), is owned. Five rows qualify: the outcome settlement bodies 0x2c5d4b0, 0x55d7010 and
   0x55d8810 (6,134 B each), 0x2c21ec0 and 0x2c5bac0. The 21 left open before rule 14 have a caller in an action-dispatch, risk or
   action-wire window (the 12 impl_abstraction handlers 0x2c2cf50 to 0x2c3c800, which orderbook part lists hold) or an
   unregistered caller that is not owned (the order batch 0x5561980 / 0x55650b0 / 0x2c28f20 and the JSON writers
   0x5af2180 / 0x5af3990).

14. Holders of one shared exchange line (rule 3) form a generic frame when they begin with the same callee and call
   the same callee right after the line, neither callee is a foundation window, and the group has at least three
   functions with at least three different callers. Every function in such a group is an instance of one generic
   exchange function, one per closure, and open rows in the group are owned (state owned-generic-instance). One
   group qualifies: `impl_abstraction.rs:279`, first call `0x2a8a770` (fees, open-order row lookup), after the line
   `0x2a88380` (the `#[track_caller]` callee that receives the Location, see the observations below). It has 14
   members with 23 callers in all, and no two of the 12 open rows share a caller: the 12 open rows `0x2c2cf50` to `0x2c3c800` (20,804 B) and `0x2c343b0`,
   `0x2c74e40`, which rule 1 already owns through `impl_abstraction.rs:276`. Each of the 12 calls the per-user rate
   check `0x239e390` (exchange, compared) or the same three-call sequence in its place, then one callee of its own
   (the closure), then line 279, then the dex-registry clearinghouse lookup (`clearinghouses.rs:11`). Inference: the
   generic is defined in `l1/src/exchange/impl_abstraction.rs`, because line 279 is the only first-party Location
   before the shared frame call and no member holds a Location of the calling component.
   The closure that an instance calls (a callee called only by group members, by fewer than three of them) is the code
   of the instance's caller: it is not owned and rule 12 does not reach through it. Eight candidates are decided
   closure-of-caller this way (12,972 B): 0x2c36af0, 0x2c3cb80, 0x2c3cf30, 0x2c3e8b0, 0x2c3edb0, 0x2c41710,
   0x2c91f80, 0x2c92600. 0x22e8390 (7,869 B), the closure of 0x2c3a5e0 and 0x2c3b470, is also called by the owned
   0x2c31c70 (`impl_trading.rs:747`), so rule 12 owns it and its callees 0x22e6180, 0x23e88a0, 0x2415580, 0x29add80,
   0x2c22790 and 0x2d3ab40. A first draft without the closure exclusion also owned the other eight closures through
   rule 12.
   Groups that do not qualify: `impl_trading.rs:401` (6 holders, first call 0x1562120 and after the line
   0x1680c10, both foundation: two bodies, perp and spot, of three copies each), `impl_outcome.rs:355` (after the
   line 0x4524e40, foundation, in all five groups), `exchange.rs:607` (the callee after the line is foundation in every
   group, mostly 0x1680e60), `stake_requirement.rs:5`
   (foundation after the line). Rule 15 decides `impl_trading.rs:401`.
15. A shared exchange line whose holders fall into at most two size classes of exactly three functions each (one
   function per code copy), where every holder makes the same first call and the same call right after the line
   (foundation callees allowed, unlike rule 14), and the holders have at least three different callers, is held by
   the code copies of one generic exchange function: an inlined helper would sit in hosts of other sizes. Its holders
   are owned (state owned-copy-instance). Only `impl_trading.rs:401` qualifies: 0x2c6a640, 0x55f7090, 0x55f7e00
   (1,834 B, perp: `clearinghouses.rs:11` after the line) and 0x2c6b3b0, 0x55f8b70, 0x55f9290 (1,813 B, spot:
   `spot_meta.rs:590`, `books.rs:14`), 10,941 B, first call the sampler 0x1562120, after the line 0x1680c10, 9
   callers (the order batch 0x2c28f20 / 0x5561980 / 0x55650b0 and six per-user loops at `qtys/mod.rs:835`).
   Observed ([instances.py](instances.py)): masked instruction similarity is 0.955 to 1.000 between copies of one
   size and 0.435 between the perp and spot bodies, which share the call skeleton (sampler, two timer reads, vtable calls +0x28 and +0x30, timer, line
   401). Inference: the line is a timed, sampled section inside a generic over the perp and spot clearinghouse. The
   other four shared lines have 16 holders in 15 or 16 sizes, or (`stake_requirement.rs:5`) differing frames.
16. An open row is another component's code when every caller that decides, walking up at most four steps through
   callers that do not (unregistered, foundation or dependency-tagged, with no specific Location of a component other
   than foundation), names that one component: its registered window, or its specific Locations; an owned or
   exchange caller stops the walk and leaves the row open. State other-caller-chain, not counted for exchange.
   Three rows qualify (14,538 B): 0x5af2180 and 0x5af3990 (6,145 B each, `impl_outcome.rs:355` inlined; the two
   bodies have 1,169 instructions each and differ in 5, each by an operand 0xb70 larger, the offset of the second
   exchange instance; [instances.py](instances.py)), reached through `Once`
   closures only from the risk windows node115-risk-spot-routes 0x5af0760 / 0x5af1060 / 0x5af0be0 / 0x5af14e0
   (`spot_clearinghouse/cl_trait.rs:626`); and 0x4fcb590 (2,248 B, the `exchange.rs:607` freeze-height assertion
   inside a lock-tracked closure), reached through the `base/src/lock_id.rs` wrapper 0x4f122c0 only from
   0x5a6e1e0 (`node/src/abci_latency_sampler.rs:60`, node-runtime).
17. Callers of exchange from outside: every function that calls an owned function, is not registered, is neither a
   row nor a candidate, and that no data pointer reaches, is decided by the caller chain of rule 16
   ([boundary.tsv](boundary.tsv), columns decision and caller_chain). It writes no inventory row and owns nothing;
   it measures what the rows cannot reach. 149 functions (842,053 B) on main 1f0bc1d972: 89 decided for one other
   component (action-dispatch 47, 207,218 B; risk 13, 38,520 B; abci 10, 21,207 B; action-wire 8, 134,620 B; info-api
   4, 11,036 B; assets 4, 22,698 B; node-runtime 2, 40,542 B; dex-registry 1), 60 left for rule 18. The order
   batch 0x5561980 / 0x55650b0 / 0x2c28f20 is decided action-dispatch: each is called only by one action-dispatch
   window (0x59d68f0 / 0x59d6660 / 0x2e41890, which clones the order action and passes its own fourth argument as the
   batch's receiver in rsi). Observed: the receiver is read at 0x7c8 / 0x7d0, 0x3ae0 / 0x3ae8 and 0x42ac in
   0x5561980 and at the same offsets plus 0xb70 in 0x55650b0, the instance shift that the exchange placement copies
   also show ([RE-006-node115-engine-copy](../RE-006-node115-engine-copy/README.md)); [instances.py](instances.py) prints
   the wrapper argument moves and the seven shifted reads, so the receiver type is the exchange state; components.json puts `l1/exchange/handlers/*` in
   action-dispatch, so a handler body with an exchange receiver is still action-dispatch. Inference, not proof.

18. Boundary rows that rule 17 leaves open are decided by their own evidence, in this order: a proof of
   RE-001-node115-function-owners (class proved) for another component (rule 7 for the boundary), then specific
   Locations (seen in at most 3 functions) that name exactly one component other than exchange and foundation (rule 5
   for the boundary). Then, to a fixpoint, a row whose every caller is a decided boundary row or a registered window of
   one component (no owned, exchange, foundation, dependency-tagged or unregistered caller) belongs to that component;
   the fixpoint decides nothing on this run. Rule 18 decides 12 rows (186,365 B): 0x28cd7a0 (45,860 B), 0x538cd30 and
   0x5397b50 (44,573 B each) are action-wire by `action/vote_global.rs:1504` (the global-vote executor, whose callers
   include the exchange windows at `impl_global.rs:974` and an unregistered recursive helper cluster 0x2beecd0 /
   0x2913750); 0x2c62820, 0x55e16d0, 0x5491190, 0x2bb52a0, 0x2bb98a0 and 0x548ebd0 are proved l1-shared
   (`bole/user_state.rs:239`); 0x2beafb0, 0x54c2af0 and 0x54c4510 are proved fees (`scaled_vlm.rs:16`). 48 rows
   (178,603 B) stay open; 21 hold no Location. Observed but not used as a rule: 0x1929ae0 and 0x4b21510 (12,631 B) are
   `UserStates` MessagePack readers (they load `struct UserStates with 6 elements`), called only from the unregistered
   clearinghouse readers 0x1beb080 / 0x4b04cf0, which the risk window node115-clearinghouse-visitor-2680850 and the
   copy 0x58c4080 call; every registered `UserStates` field visitor and serializer is risk.
19. Counting (run of 2026-12-23, main ef454c50bb). `total_function_windows` for exchange is the number of owned rows,
   1,337. Boundary rows still open after rule 18 (51, 176,743 B) are not counted: calling an owned function is what a
   dispatcher, executor or shared helper does, not evidence that the caller is exchange code, and none of the 49 loads
   a Location under an exchange path (checked in tests/test_exchange_owned_inventory_115.py, which scans each body
   again). 27 of them load Locations of other components only (mostly shared `spot_meta.rs` and `qtys` lines of
   assets), 22 load none. This is the convention of RE-012-node115-node-runtime-function-inventory (its open rows are
   "not counted"). If a later rule or match shows that a boundary row is exchange code, it becomes a row and the
   number grows; the identity gate does not change with this number.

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
python3 research/work-items/RE-010-i3919-exchange-owned-inventory/instances.py
python3 tools/run_tests.py --only tests/test_exchange_owned_inventory_115.py
```

Needs Capstone 5.0.7. Without `--check` the script rewrites both tables from the live registry. Output is in
[offline.log](offline.log).

## Open shared-line functions (observations)

The 26 open functions of the 2026-12-22 run (21 after rule 13) carry only shared exchange lines and lower modules (`dex_registry`, `books`, `spot_meta`).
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

1. Match the 234 uncompared owned functions (1,426,968 B), largest families first (state decoders, begin_block,
   global handlers, end_block, the state clone).
2. Decide the 49 open rows of [boundary.tsv](boundary.tsv) where evidence allows (the UserStates readers 0x1929ae0 /
   0x4b21510 look risk-side; 0x2bfd360 / 0x54e6510 / 0x54e9610 are spot transfer helpers with assets Locations); a row
   proved exchange joins the count.
3. Recheck the 65 dependency-generic rows that call only serde functions (limit (b) of rule 12).
