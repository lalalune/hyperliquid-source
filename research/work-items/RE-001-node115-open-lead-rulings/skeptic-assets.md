# Skeptic review of verdicts.tsv (237 assets/lead rulings)

Static reading of artifacts/node/115/hl-node only. Own decoder: FDE table, capstone over all of .text, RELATIVE relocations, so that
calls through the GOT count as callers. None of the table's scripts or pickles were used. Nothing was built, landed or changed.

## Scope
- All 172 "strong" rulings: callers, Locations, position between functions with an own Location, registered neighbours.
- Read more closely (callees, strings, neighbours): about 60, large ones and moves out of assets first.
- Weak (33) and undecided (32) rulings: only their caller and Location lists were compared. Their owners were not judged.

## What holds
- Caller and Location lists: 237 of 237 equal mine, GOT calls included.
- Order rule, own leave-one-out (l1 files without the shared accessor files, neighbours at most 50 functions away): 111 of 113. The two misses
  are 0x2c62820 (bole/user_state.rs) and 0x2c774c0 (dex_registry.rs), both inside the exchange run.
  File order in the runs fits length-prefixed names (11impl_global, 12impl_outcome, 16impl_spot_deploy, 17stake_requirement, 19impl_outcome_deploy,
  25simulate_portfolio_margin, 9end_block, 9impl_user). impl_vault.rs is the one file out of place. It is an inference, not proof.
- 94 of the 115 strong exchange, risk, l1-shared and vaults rulings have an own Location of the named module on both sides in my list.

## Refuted: 24 rulings
A. sysroot:alloc, 15 rows: 0x22c08f0 0x2343d20 0x23446c0 0x2348510 0x234b000 0x2357a10 0x235e200 0x23646e0 0x2379dc0 0x3d72dd0 0x5b70590
   0x5b753b0 0x5b8f0e0 0x5b96410 0x5b96cd0.
   The shape (collect into a Vec) is right, the owner is not singled out. Each body holds first-party closure code with a spot_meta.rs or
   pdi.rs Location. Function-owners README: only "library generics that name no first-party type stay with the library". In the same
   from_iter and Map-fold runs, all 15 registered bodies whose first-party Locations are only assets files are in component assets:
   11 without a tag (0x235e980 and 0x2380b20 are labelled Vec::from_iter with spot_meta.rs:119; 0x234b760, 0x236a120, 0x5b7c5a0, ...) and
   4 as assets/rust-alloc (0x3dafb40 0x5b72670 0x5b93f40 0x5b94100). The table does not mention this.
   Small errors: 0x5b70590 and 0x5b96cd0 grow through grow_one, not do_reserve_and_handle; 0x2444c50 in row 0x22c08f0 is IntoIter::dying_next, not a bulk build.
B. sysroot:alloc, 3 rows: 0x2703da0 0x5864c60 0x58655d0. The model they cite, 0x2703230, is registered as dex-registry without a tag, not as
   alloc. 0x2703da0 stands between it and action-dispatch 0x27048a0, so "registered alloc windows on both sides" is false there. The bodies hold
   order-batch code (they call the exchange spot placement 0x2c6b3b0 / 0x55f8b70 / 0x55f9290).
C. sysroot:core, 2 rows: 0x37bf240 0x37c20f0. All 9 registered bodies of that run with a first-party Location are risk or assets, untagged.
   0x37bfc90 (pdi.rs:32 only, like 0x37bf240) is assets; 0x37c0fd0 and 0x37c1480 (pdi.rs:32 and oracle.rs:433, both also in 0x37c20f0) are risk.
D. exchange, 3 rows: 0x2c61630 0x2c61b30 0x2c62590. "Copies sit at the same place of the other run" is false: 0x55deb20 is followed by
   0x55debb0, 0x55ded30, 0x55defd0, and the best shape score in the whole other run is 0.61. The nearest upper Location is
   bole/user_state.rs:239, which the table takes as inlined here and as own at 0x2bb52a0. Callers do not help (0x296a390 is info-api).
   Exchange stays possible, as weak.
E. info-api, 1 row: 0x2ed5b30. Not inside the run but at its edge: below are four alloc BTree bodies, one info-api name function and core sort
   code; above is a type registered as exchange. Its only caller 0x2b7ca30 is unregistered. No function of the run 0x2ed5280-0x2f19520 holds an
   info_server Location, and 0x2f19520 is a rate-limiter initializer, not the request handler. Weak at best.

## Evidence overstated, owner not refuted (treat as weak)
- 0x2bb2ec0 0x547d430 0x547d910 (risk): one-sided order plus callers, which is "weak" by the definition in NOTES.md.
- 0x42019b0 (risk), 0x5180e40 (risk), 0x5492440 (l1-shared): one side only; the shape family supports them.
- 0x4e2abe0 (crate:revm): it has no Location and no string, so the cited sentence does not apply. Only its callee set_precompile_addresses and
  its caller 0x54647c0 speak for revm.
- 0x55a07e0 0x55a12e0 (exchange): the "copies" sentence is false too. Their copy is 0x2a89500 (shape 1.00), outside the exchange run. The bracket holds.

## Systematic flaws
1. Module is not component. The bracket shows module l1::exchange, 77 strong rows. components.json gives l1/exchange/* to exchange but
   impl_execute_action.rs and handlers/* to action-dispatch. No such path is in the binary, so nothing in it can draw that line. Of the
   registered untagged windows without an exchange Location in the two runs, 382 are action-dispatch and 76 exchange. "Not assets" holds; "exchange, not
   action-dispatch" needs a decision by the coordinator. The table does not say so.
2. Library generics with first-party closures go to the sysroot (A to C). The same question is open for 0x236b1e0 0x5b78020 0x37c0340 (qtys
   Locations) and for rows without a Location that call first-party helpers (0x236b500 0x2384360 0x3dbda80 0x3dcc920). crate:rayon 0x5b389b0 and
   0x5b3aea0: registered precedent keeps the component and adds the vendored-crates tag.
3. One sentence for all exchange rows: "copies sit at the same place of the other run" was not checked per row; it is false for 5 rows.
4. Registered twins disagree and are not named as a conflict: 0x2bec9d0 (0x54c5f30, 0x54c64a0), 0x2bfc4e0 (0x54e46c0, 0x54e50b0), 0x2c52480 (0x55c2510,
   0x55c2db0), 0x2c53850 and 0x55c5530 (0x55c4cc0), 0x2c552f0 and 0x55c8120 (0x55c86c0) are ruled exchange while those twins are registered
   as assets. Move both or neither.
5. bole rows use the path rule (l1-shared) against type-owners.tsv (exchange); TWAP rows use the type owner (orderbook), with no source path.
   Both are defensible, the rule should be one.

## Use
Usable for "not assets" on the strong exchange, risk, vaults, l1-shared, evm, revm and orderbook rows, minus D and the overstated rows.
Do not move A, B, C, E on this table. Settle flaws 1 and 2 before any registry change.
