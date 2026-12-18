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
`--write` (see [offline.log](offline.log)).

| Class | Functions | Bytes | Meaning |
| --- | ---: | ---: | --- |
| reviewed, first-party, orderbook | 978 | 1,083,506 | registered windows whose extent is a complete FDE |
| core file | 20 | 177,045 | not compared; names a file in `l1/src/book/` |
| calls core | 26 | 108,634 | not compared; calls a core-file function directly, so a lead for orderbook |
| other file, exchange `impl_*` | 39 | 304,039 | not compared; names an `l1/src/exchange/impl_*` file, so a lead for exchange |
| other file, other component | 30 | 233,214 | not compared; names a first-party file of another component (owner column), so not orderbook |
| accessor file | 137 | 318,306 | not compared; names only files whose code is inlined everywhere |
| no file | 228 | 258,981 | not compared; names no first-party file |
| reviewed, other owner or library | 55 | 23,704 | in a source list, but not orderbook code |

The accessor-file and no-file rows are open: 365 functions, 577,287 bytes. Until each has an owner, a total would be a guess.
The first three rows, 1,024 functions (1,369,185 bytes), can be named today; the 69 other-file rows (537,253 bytes) are
leads for other components and stay out of any orderbook total.

## Why these rules and no others

- **A book source file names the owner.** All 20 file references from reviewed functions to the four files in
  `l1/src/book/` are from orderbook windows. This is not independent: reviewers saw the same `Location`.
- **An exchange `impl_*` file is weaker.** The 15 reviewed references go to exchange, but `impl_trading.rs` and
  `impl_vault.rs` have no reviewed function at all. `research/components.json` assigns these files to exchange, also
  `impl_vault.rs`, which issue #3915 lists under vaults.
- **A first-party file of another component excludes orderbook.** Of 1,053 reviewed windows that name a first-party
  file outside `l1/src/book/` and outside the accessor files (`books.rs`, `clearinghouses.rs`, `spot_meta.rs`,
  `perp_dex.rs`, `perp_meta.rs`, `asset/pdi.rs`, `qtys/*`), 0 are orderbook, 960 belong to that file’s component and
  93 to a third one (`other_component_file_rule` in `records.json`). So these rows are leads for the named component
  only; the owner column names it. The largest: three copies of a `vote_global.rs` body (135,006 B, action-wire) and
  the begin-block body 0x2bdf8f0 (46,769 B; names `begin_block.rs`, `dex_registry.rs`, `oracle.rs`, `bucket_guard.rs`).
- **`books.rs`, `clearinghouses.rs`, `spot_meta.rs`, `perp_dex.rs` and `qtys/*` name no owner.** `books.rs` appears in 47
  reviewed orderbook functions and in 18 others. `records.json` has the counts for every file.
- **Callees help, on a small sample.** All 16 reviewed functions that call a core-file function directly, and name no
  core file themselves, are orderbook. These rows are still leads: order modification may belong to exchange.
- **Callers do not help.** Of 1,013 reviewed functions that only orderbook functions call, 204 are orderbook, 67 belong
  to other components and 742 are library code. Caller counts are recorded but decide nothing.

## The old inventory is out of date

Of its 749 functions, 24 are now reviewed as library code or another component, and 426 registered orderbook windows are missing from it.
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
class differs. It reports rows whose review state changed since the snapshot. Six altered rows are rejected. Output: [offline.log](offline.log).

## Cross-check with the swarm owners table (2026-12-17)

[owners.tsv.gz](../RE-001-node115-function-owners/README.md) gives a lead or owner for each of the 365 open rows. None
of its rules settles them here: 117 accessor rows (237,444 B) are `inlined-location` leads, the rule this inventory
already uses; 70 no-file rows (130,702 B) are `library-location` leads, which agree with registered owners in only 72%
of the hold-out cases of that packet; the rest are caller or old-inventory leads, or unknown. One row is proved there:
0x38d9ee0 (2,816 B) by `own-location` `l1/src/spot_meta.rs:1206`, which owners.tsv files under assets. It stays
open here because `spot_meta.rs` is an accessor file in this inventory. It is a lead for assets, not orderbook.
These counts are from a one-off join of the two tables and are not part of the replay.

## Next

Settle the accessor-file rows first, largest bytes first, by reading what each function does with the inlined access.
Largest open: the order-batch bodies 0x55650b0, 0x5561980 and 0x2c28f20 (14,115 / 14,115 / 13,643 B), each called once
from an action-dispatch window; the bodies 0x55556a0, 0x55581e0 and 0x2c22790 (about 11 KB). Callers alone decide nothing
(see above), so each needs its code read.
