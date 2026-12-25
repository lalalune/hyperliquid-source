RE-009 #3923: what ties the uncompared functions near abci to an owner?
=======================================================================

Target: Linux x86-64 hl-node #115,
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Addresses are ELF VAs. Read as data, never run.

Scope
-----

972 complete FDEs (852,255 B) that had no comparison window on 2026-12-17: 325 from the abci mapped inventory, 812
from the address-proximity work allocation, 165 in both. The listed_by column says which. Both lists are leads.
This packet records evidence for an owner. It registers no window and changes no gate.

Result
------

evidence.tsv has one row per function. Its class depends only on the panic Locations the function references.

| Class | Functions | Bytes | Owner column |
| --- | ---: | ---: | --- |
| Locations of abci only | 8 | 16,438 | abci |
| Locations of one other component only | 34 | 73,220 | that component |
| Locations of several components | 20 | 131,729 | open, candidates listed |
| Library Locations only | 244 | 306,952 | open, crates listed |
| No Location | 666 | 323,916 | open |

* Observation: 34 functions on the abci lists reference only another component. By component: assets 15,
  foundation 7, l1-shared 3, dex-registry 3, orderbook 2, and one each for evm, consensus, node-runtime and risk.
  Workers should register them there unless stronger evidence is found.
* 910 functions (630,868 B) have no first-party Location. Nothing here says they are abci code.

Two disputed functions
----------------------

0x2ae41e0 (11,142 B) and 0x2cde430 (10,657 B) were claimed by both the abci and the node-runtime closures. Decision:
node-runtime owns both, abci is a user.

* Observation: each references the same ten first-party Locations. Eight are in node/src/hl_node.rs, lines 165 to 289.
  Two are in l1/src/abci/state.rs, 102:40 and 113:9. Both are called from 0x2ae1690, whose Locations are in tokio
  runtime context, handle and park code. 0x2ae41e0 is also called from 0x2b404b0, a registered tokio
  current-thread scheduler window. offline.log has the list.
* Inference: they are two copies of the async main body of hl_node.rs, polled by the tokio runtime. The state.rs lines
  are a restore step inlined into it. The evidence.tsv rows keep their class "several-components".

End-of-block root pair
----------------------

0x5a07ec0 and 0x5a08720 (2,140 B each, the root at end of block in issue 3923) have owner "unknown" in
RE-001-node115-function-owners: their first-party Locations are one in l1/src/abci/engine.rs and one in
l1/src/exchange/exchange.rs. Decision: abci owns both.

* Observation (`detail.py --users`, end of offline.log): engine.rs 316:46 is referenced by these two functions only.
  exchange.rs 607:17 is referenced by 11 functions, among them 0x54897e0, 0x5443930 and 0x59ec200, so it is a shared
  helper inlined into many bodies. The callers are the apply_block bodies 0x5a04e40 and 0x5a06600 (engine.rs 168 to 171),
  0x5a08f80 and 0x5a6bfb0 (node.rs). The first-party callees are registered abci windows: state_save_and_link,
  the ABCI hash writer bridges and the visor state write.
* Inference: the body is engine.rs code with an inlined exchange.rs helper. This is a Location and caller rule, not a
  source match; the functions stay uncompared.

Catch-up end-of-block step
--------------------------

0x2d25620 (8,099 B, issue 3923 item with an abci Location) has owner "unknown" in RE-001-node115-function-owners:
one first-party Location each in l1/src/abci/engine.rs (316:46), l1/src/exchange/exchange.rs (607:17) and
base/src/l1_map/entry.rs (64:17). Decision (2026-12-24): abci owns it, by the same rule as the end-of-block root pair.

* Observation (detail.py --users, offline.log): it references the same engine.rs 316:46 and exchange.rs 607:17 lines
  as 0x5a07ec0 and 0x5a08720 (its own record of 316:46, used by this function only). exchange.rs 607:17 is shared by 4
  functions and entry.rs 64:17 by 117, so both are inlined helpers. Its callers are the third apply_block body
  0x2d23610 (engine.rs 168 to 175) and the abci catch-up constructor 0x2d275d0.
* Observation (structure.py, offline.log): its direct calls run in the order of the registered selector 0x5a07ec0:
  raw root through the hash writer bridge 0x2bb37c0, then history insertion, state_save_and_link_live 0x22ed1f0, the
  linked checkpoint call 0x452aab0, the visor save wrapper 0x2c7d760, the second history insertion and the maintenance
  thread spawn 0x2d46820. Where 0x5a07ec0 calls the two history records 0x5a03fa0 and 0x5a046f0, this body holds
  both inline: each block has the L1Map insert (VecDeque binary_search_by / insert_mut, BTreeMap VacantEntry insert,
  from_iter), 50 next_back calls (5 btree Iter plus 45 l1_map Iter, and 4 plus 46; each record has 7 plus 43),
  L1Map::split_off and BTreeMap drop.
* Inference: 0x2d25620 is the end-of-block step instantiated for the live (catch-up) engine, with the history
  record and L1Map::insert inlined. It cannot be matched before the history record 0x5a03fa0 / 0x5a046f0 is.
  This is a Location, caller and call-order rule, not a source match; the function stays uncompared.

Startup restore and loader pair
-------------------------------

0x2ae41e0 (11,142 B) and 0x2cde430 (10,657 B), the restore and loader startup functions of issue 3923, are also
claimed by the node-runtime closure (issue 3927). RE-001-node115-function-owners gives both the lead
`component:node-runtime` (rule inlined-location). Decision: node-runtime owns both; abci drops its claim.

* Observation (detail.py --users, end of offline.log): each body references eight Locations in node/src/hl_node.rs
  (lines 165 to 289) and two in l1/src/abci/state.rs (102:40 and 113:9). Every hl_node.rs record a body uses is used by
  that body only; the two bodies hold separate records with the same lines and columns, so they are two codegen copies
  of one hl_node.rs function. The state.rs records are shared: 102:40 by 3 functions and 113:9 by 2.
* Observation: the callers are tokio block_on code (0x2ae1690, and 0x2b404b0, a registered tokio current_thread
  window). The first-party callees mix abci windows (state diagnostic message 0x2600610, restore publishers
  0x2a8df90 and 0x2c7cba0) with node-runtime windows (drop glue, wallet and action decode results).
* Inference: the bodies are hl_node.rs async code that inlines abci state-load helpers. This is a Location and caller
  rule, not a source match; the functions stay uncompared and belong to the node-runtime inventory.

How far to trust the owner column
---------------------------------

It is an inference. RE-001-node115-fde-component-ownership tested the same rule on reviewed windows: 592 of 635
were right, 16 were library code and 27 belonged to another component. Inlining can carry a Location into another
module, which is likely for generic foundation files such as l1_map/entry.rs. The same packet found that a
single calling component is right in 168 of 1,677 cases, so callers are counted here but assign nothing.

The callers column counts functions with a direct branch to the function or that take its address, pointer_slots
counts relocated data slots, and tail_jump_callers counts callers that are a lone jump.

Gate
----

total_function_windows stays null. A total needs an owner for the 930 open rows, and this table gives none.

Reproduce from the repository root
----------------------------------

    python3 -B research/work-items/RE-009-node115-abci-owner-evidence/evidence.py
    python3 -B research/work-items/RE-009-node115-abci-owner-evidence/detail.py 0x2ae41e0 0x2cde430
    python3 -B research/work-items/RE-009-node115-abci-owner-evidence/detail.py --users 0x5a07ec0 0x5a08720
    python3 -B research/work-items/RE-009-node115-abci-owner-evidence/detail.py --users 0x2d25620
    python3 -B research/work-items/RE-009-node115-abci-owner-evidence/structure.py
    python3 tools/run_tests.py --only tests/test_abci_owner_evidence_115.py

The script recomputes every column except listed_by from the binary and research/components.json. The list itself is a
snapshot: later registrations do not change it.
