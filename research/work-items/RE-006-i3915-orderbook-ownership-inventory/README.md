# RE-006 #3915: which node #115 functions does the orderbook own?

- Component: `orderbook`. Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Claim status: observation for extents, `Location` references, callers and registry state. Inference for the
  owner of any function no reviewed window covers. No window, gate or `total_function_windows` change.

## Question

The identity gate needs a fixed list of orderbook functions. Can one be recorded now, and is the 749-function
[mapped inventory](../RE-006-node115-orderbook-mapped-inventory/README.md) a usable start?

## Result: no list can be recorded yet

[inventory.tsv](inventory.tsv) has one row for each function in any of five sources: the registered orderbook
windows, functions with an `l1/src/book/` or `l1/src/slab/` `Location`, functions with a `books.rs` `Location`, the
old inventory, and the current work list for this component. Numbers are from the registry at the time of the last
`--write` (see [offline.log](offline.log)): 2026-12-24 (orderbook-lead run 20, registry of main at d4681ebb86), with the work list
`/home/user/parts/orderbook-lead.tsv` (537 functions; an allocation by address, input only). Since the run-12 write the universe grew from 1,948 functions
(3,192,828 B) to 2,087 (3,396,639 B; run 19: 2,073, 3,378,437 B; run 17: 1,994, 3,233,714 B), mostly windows the part workers registered (2026-12-19: 1,844, 3,010,102 B).

| Class | Functions | Bytes | Meaning |
| --- | ---: | ---: | --- |
| reviewed, first-party, orderbook | 1,631 | 2,050,495 | registered windows whose extent is a complete FDE |
| core file | 19 | 175,530 | not compared; names a file in `l1/src/book/` |
| calls core | 20 | 102,403 | not compared; calls a core-file function directly, so a lead for orderbook |
| read text, orderbook | 10 | 24,580 | not compared; the callers and callees named in `read.tsv` (checked by the replay) are orderbook windows, so a lead for orderbook |
| other file, exchange `impl_*` | 32 | 292,207 | not compared; names an `l1/src/exchange/impl_*` file, so a lead for exchange |
| other file, other component | 24 | 225,293 | not compared; names a first-party file of another component (owner column), so not orderbook |
| dispatch callee | 16 | 65,741 | not compared; every caller is a reviewed action-dispatch window, so not orderbook (owner open) |
| caller component | 16 | 37,869 | not compared; every caller is a reviewed first-party window of one other component, so not orderbook (owner open) |
| caller file | 22 | 103,969 | not compared; every caller names first-party files of one other component only, so not orderbook (owner open) |
| read text, other | 11 | 43,009 | not compared; loads texts of another component's code, or has the callers / callees named in `read.tsv` (checked by the replay), so not orderbook |
| accessor file | 42 | 93,593 | not compared; names only files whose code is inlined everywhere |
| no file | 29 | 44,760 | not compared; names no first-party file |
| reviewed, other owner or library | 215 | 137,190 | in a source list, but not orderbook code |

The accessor-file and no-file rows are open: 71 functions, 138,353 bytes. Until each has an owner, a total would be a guess.
The first four rows, 1,680 functions (2,353,008 bytes), can be named today (the 10 read-text rows as a lead); the 56 other-file rows (517,500 bytes) are
leads for other components and the 54 dispatch-callee, caller-component and caller-file rows (207,579 bytes) and the 11 other read-text rows (43,009 bytes) are not orderbook; all
of these stay out of any orderbook total.

**Read rows, run 20 (2026-12-24).** `read.tsv` tokens now also take `callee:0x..` (a direct callee, checked against the call
graph like `caller:`). 15 open rows were settled by reading: 10 orderbook leads (spot / perp open-order row collections
0x58e9e20 / 0x58ea8d0 and 0x23da5f0 / 0x23dafd0 called by order preparation and calling the orderbook row builders; the
order-modify twins 0x23e7280 / 0x23e7940; the TWAP slice bodies 0x5a305e0 / 0x5a33760; the perp_rest steps 0x5919780 /
0x5919fc0), two exchange pieces of the order-batch handler 0x55650b0 (0x5932490, 0x59316a0) and three assets quote-token deploy
checks (0x2c52d30, 0x55c3680, 0x55c3ea0). The orderbook leads are an inference from caller and callee windows; they are
not counted as reviewed and do not enter data.py.
The accessor-file and no-file rows are open: 95 functions, 187,683 bytes. Until each has an owner, a total would be a guess.
The first three rows, 1,653 functions (2,305,853 bytes), can be named today; the 65 other-file rows (532,224 bytes) are
leads for other components and the 57 dispatch-callee, caller-component and caller-file rows (211,159 bytes) and the 6 read-text rows (30,316 bytes) are not orderbook; all
of these stay out of any orderbook total.

**Owner move, run 11 (2026-12-22).** Seven windows of the open order tracker value types moved from `risk` to `orderbook`
in `research/byte-windows/fp-risk.json`: the six 25-byte `Visitor::expecting` bodies of `struct UserData` (0x2d4a650,
0x44dc490, 0x51ad7e0) and `struct PerpData` (0x2d4a140, 0x44dc030, 0x51adb50), and the derived `PerpData` visit_seq over a
byte slice 0x184f600 (979 B; its `vendored-crates` tag is dropped, as for its orderbook siblings 0x2fd6340 / 0x4826f50).
Basis (observation): every other registered decoder and writer of the two types is orderbook (20 windows, among them
the parent any_inner reader 0x18e0910 that calls 0x184f600 at 0x18e1bb5, per RE-007-risk-perp-data-byte-visitor), the
`UserData` writers are the value of `OpenOrderTracker` (type owner orderbook), and the risk labels came from the
address-neighbour debug wave. The RE-001 `type-owners.tsv` rows (`UserData` reviewed risk, `PerpData` split) are pinned to
its own commit and are not regenerated here.

## Why these rules and no others

- **Calling only orderbook code does not name the owner (run 19, measured).** Of the reviewed windows whose reviewed
  first-party callees are all orderbook (outside the core files), 420 are orderbook, 592 library (drop glue, collection
  and serde instances over orderbook types) and 45 other components (records.json `orderbook_callee_rule`). Many open
  rows have this shape (for example 0x58e9e20 / 0x58ea8d0, 0x23e6740 / 0x23e6ce0, 0x58f6d70 / 0x58f73d0), so they stay
  open until a reading or a compiled match settles each one (run 20 settled 0x58e9e20 / 0x58ea8d0 by reading their
  callers and callees, see above).

- **A book source file names the owner.** All 20 file references from reviewed functions to the four files in
  `l1/src/book/` are from orderbook windows. This is not independent: reviewers saw the same `Location`.
- **An exchange `impl_*` file is weaker.** The 15 reviewed references go to exchange, but `impl_trading.rs` and
  `impl_vault.rs` have no reviewed function at all. `research/components.json` assigns these files to exchange, also
  `impl_vault.rs`, which issue #3915 lists under vaults.
- **A first-party file of another component excludes orderbook.** Of 1,184 reviewed windows that name a first-party
  file outside `l1/src/book/` and outside the accessor files (`books.rs`, `clearinghouses.rs`, `spot_meta.rs`,
  `perp_dex.rs`, `perp_meta.rs`, `asset/pdi.rs`, `qtys/*`), 4 are orderbook, 1,062 belong to that file’s component and
  118 to a third one (`other_component_file_rule` in `records.json`). So these rows are leads for the named component
  only; the owner column names it. The largest: three copies of a `vote_global.rs` body (135,006 B, action-wire) and
  the begin-block body 0x2bdf8f0 (46,769 B; names `begin_block.rs`, `dex_registry.rs`, `oracle.rs`, `bucket_guard.rs`).
- **`books.rs`, `clearinghouses.rs`, `spot_meta.rs`, `perp_dex.rs` and `qtys/*` name no owner.** `books.rs` appears in 47
  reviewed orderbook functions and in 18 others. `records.json` has the counts for every file.
- **A function that only action-dispatch windows call is not orderbook.** Of 117 reviewed windows whose every caller
  is a reviewed action-dispatch window (dispatch windows themselves left out), 0 are orderbook: action-wire 11,
  exchange 13, dex-registry 8, fees 4, staking 4, abci 4, assets 3, bridge 1, vaults 1, foundation 7, library 61 (`dispatch_callee_rule` in
  `records.json`). The owner column says `elsewhere` because the rule names no single owner. The largest rows are the
  order-batch handlers 0x5561980 and 0x55650b0 (14,115 B each) and 0x2c28f20 (13,643 B); each is called only from an
  action-dispatch wrapper (0x59d68f0, 0x59d6660, 0x2e41890) and calls 0x55f8b70 (`impl_trading.rs:401`). Issue #3915
  and the exchange lead route these three to exchange (inference, not decided by this rule). A row in this class can
  return to accessor or no file if a caller's review state changes; the replay counts that as a move.
- **A function that only one other component calls is not orderbook.** Of 27,554 reviewed windows whose every caller
  is a reviewed first-party window of a single component other than orderbook (functions reached through a pointer
  left out), 58 are orderbook (0.21%), 6,508 belong to the callers' component, 1,334 to a third one and 19,654 are library
  code (`caller_component_rule` in `records.json`). So the rule excludes orderbook but names no owner: the owner
  column says `elsewhere`. It is applied after the core-file, other-file, dispatch and calls-core rules, so a row that
  calls a core-file function stays a calls-core lead. Like the dispatch rule, a row can move if a caller's review state
  changes.
- **A function whose every caller names files of one other component is not orderbook.** For each caller, take the
  components of the non-accessor first-party files its own `Location`s name (none from `l1/src/book/`); if every
  caller names exactly one such component, the same for all callers and not orderbook, the row is `caller-file`.
  Of 1,254 reviewed windows that meet this and not the caller-component rule (functions reached through a pointer left
  out), 7 are orderbook (0.6%), 277 belong to the named component, 334 to a third one and 636 are library code
  (`caller_file_rule` in `records.json`). Seven of the exceptions (run-12 snapshot) are book walks called by outcome or global exchange code
  (0x50ea570, 0x50eab10, 0x50eb8f0 and 0x57cbc20 from the `impl_outcome.rs` bodies 0x5af2180/0x5af3990; the
  `perp_op` bodies 0x2c3f390, 0x5593ec0, 0x559cb10), so a row here can still be a book helper: it is an exclusion with
  a measured error, not a proof. It is applied last, after the caller-component rule. Largest rows: the state clone
  0x55ea030 (40,220 B), and 0x55556a0 / 0x55581e0 (11,072 B each), which the `impl_outcome.rs:355` bodies 0x5af3990 /
  0x5af2180 call and which call the spot placement 0x58fe4d0 three times each.
- **A row read by hand names its owner by the texts it loads.** `read.tsv` lists rows settled by reading the function,
  with a lead owner and texts that must be referenced from the function (a `.rodata` address whose bytes begin with
  each text); the replay fails if one is not. 0x25fbb90 (10,646 B) writes the consensus error enum (`QcNoQuorum`,
  `Equivocation`, `TcBadQc`, `BadHeartbeatAck`): lead consensus. 0x2c55a20 and its copy 0x55c8fe0 (3,558 B each)
  check a spot token deployment (`missing token max_supply`, `vaults and subaccounts are not allowed`): lead exchange,
  which `components.json` gives deployment. The lead is not a registered owner.
  A `texts` entry `caller:0x...` instead names a direct caller the reason relies on, which the replay checks in the
  call graph. Run 17: the three copies 0x2d1d880 (4,570 B), 0x5185700 and 0x51866a0 (3,992 B each) are each called by
  exactly two reviewed windows, an abci `Hyperliquidity::ensure_orders gate` (0x2d1d600, 0x5185480, 0x5185200) and a
  foundation timed bucket `hyperliquidity_ensure_orders` (0x2c7e0b0, 0x5617780, 0x5617ba0), and call order-book cancel
  and best-price helpers (0x58e0b40, 0x50eb430 from 0x5185700). Lead l1-shared, which holds the registered
  `Hyperliquidity` type windows (inference from caller labels written by other lanes; no text of their own).
- **Callees help, on a small sample.** All 22 reviewed functions that call a core-file function directly, and name no
  core file themselves, are orderbook. These rows are still leads: order modification may belong to exchange.
- **Callers do not help.** Of 1,952 reviewed functions that only orderbook functions call, 511 are orderbook, 100 belong
  to other components and 1,341 are library code. Caller counts are recorded but decide nothing.

## The old inventory is out of date

Of its 749 functions, 60 are now reviewed as library code or another component, and 951 registered orderbook windows are missing from it.
It also took 189 functions because their neighbours were orderbook code, a rule later found right in
[43 of 184 cases](../RE-001-node115-neighbour-attribution-test/README.md). Use this table instead for any denominator.

## Limits

The universe comes from the five sources, so an orderbook function outside all of them is not listed. The work list is
an allocation by address, kept here as input only. Only direct calls, calls through GOT slots, address-taking
instructions and relocated pointers count as references.

## Reproduce

```sh
python3 research/work-items/RE-006-i3915-orderbook-ownership-inventory/inventory.py
python3 tools/run_tests.py --only test_orderbook_i3915_ownership_inventory_115.py
```

Needs Capstone 5.0.7. The replay recomputes every row from the capture. It fails if an extent, file, caller count or
class differs. It reports rows whose review state changed since the snapshot. Six altered rows and three altered read-text checks are rejected. Output: [offline.log](offline.log).

## Cross-check with the swarm owners table (2026-12-17)

[owners.tsv.gz](../RE-001-node115-function-owners/README.md) gives a lead or owner for each of the 365 open rows. None
of its rules settles them here: 117 accessor rows (237,444 B) are `inlined-location` leads, the rule this inventory
already uses; 70 no-file rows (130,702 B) are `library-location` leads, which agree with registered owners in only 72%
of the hold-out cases of that packet; the rest are caller or old-inventory leads, or unknown. One row is proved there:
0x38d9ee0 (2,816 B) by `own-location` `l1/src/spot_meta.rs:1206`, which owners.tsv files under assets. It stays
open here because `spot_meta.rs` is an accessor file in this inventory. It is a lead for assets, not orderbook.
These counts are from a one-off join of the two tables and are not part of the replay.

## Next

Settle the accessor-file and no-file rows, largest bytes first, by reading what each function does. Largest open
(run 17 write): 0x2c22790 (10,692 B; `books.rs`, `spot_meta.rs`; its one caller 0x22e8390 is a caller-file row, and
it calls the spot preparation 0x23e88a0 three times, as the impl_outcome-called 0x55556a0 / 0x55581e0 call 0x58fe4d0:
a lead for the outcome settlement, not decided), and the three copies 0x2c509b0 / 0x55bef10 / 0x55c0010 (4,344 B each;
`asset/pdi.rs`, `books.rs`, `dex_registry/perp...`; PDI price ranges and best prices). Since run 12 the state clone
0x55ea030, 0x55556a0 / 0x55581e0 and 0x22e8390 are caller-file rows and 0x25fbb90 a read-text row (inventory.tsv).
