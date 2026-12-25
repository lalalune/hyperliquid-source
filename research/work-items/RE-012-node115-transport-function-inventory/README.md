# RE-012: transport function inventory for node 115 (issue 3911)

> Superseded on 2026-12-25 for the function total: `research/progress.json` now takes it from
> [RE-012-i3911-transport-binary-inventory](../RE-012-i3911-transport-binary-inventory/README.md), which decides the list
> from the binary. The owner reviews below stay valid. Do not write the total of this packet to progress.json again.

- Component: `transport`. The identity gate stays false.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The binary is not read or run by this packet;
  it combines two committed products that were derived from it.
- Question: how many functions make up `transport`, so that `total_function_windows` in `research/progress.json`
  is a count with a list behind it?
- Claim status: the list is an observation of the registry and the owner table at the commit in [offline.log](offline.log).
  The 3 lead rows are inferences of the owner table and are provisional.

## Rule

[inventory.py](inventory.py) takes:

1. every registered node115 window (`research/byte-windows/*.json` and `research/byte-windows.json`) with component
   `transport` and no `dependency` tag. Its state comes from `research/catalogue/byte-coverage.json`: raw-equal,
   equal outside relocation fields, or extent mismatch (the rebuild has the wrong size; no byte credit). A window
   registered after the committed catalogue was generated is listed as such;
2. every row of the owner table (`research/work-items/RE-001-node115-function-owners/owners.tsv.gz`) whose owner is
   `component:transport` and whose extent no registered window covers. Rows with class `proved` (own panic Location or
   own type) are `uncompared-proved`; the others are `uncompared-lead`.

Owner-table rows that a window of another component (or a dependency-tagged transport window) already covers are not
counted; they are listed in [excluded.tsv](excluded.tsv) with the registered owner. The registered owner wins.

## Result ([summary.tsv](summary.tsv), [inventory.tsv](inventory.tsv))

| State | Functions | Bytes |
| --- | ---: | ---: |
| Compared, raw-equal | 246 | 149,919 |
| Compared, equal outside relocation fields | 0 | 0 |
| Registered, not yet in the committed catalogue | 0 | 0 |
| Uncompared, owner proved | 0 | 0 |
| **Total** | **246** | **149,919** |

Refresh for the [identity closure](../RE-012-i3911-transport-identity-closure/README.md), 2026-12-25: `0x4783530` (3 B) is newly registered. The states are those of the
committed catalogue.

Refresh 2026-12-25 on main f64066e846: every counted function is compared. `0x477dea0` and `0x4784130` are newly registered.
`0x154f790` (182 B) leaves: it was corrected to foundation on 2026-12-24 (below), the hourly copy registration then gave it the owner of
its source window again, and the move is now recorded, so that job keeps it.

No extent mismatch and no uncompared lead is left: the dec24 packets registered 0x5ab4390, 0x2b788e0, 0x5ab2e60,
0x5ab2680, 0x4772530 and the three channel sends 0x2ceda40, 0x2cedc50, 0x2cedf60.

65 owner-table rows (81,938 B) are registered under another component or as dependency code and are excluded.
They include the 24 `GossipPriorityGasAuction`
and `GossipPriorityGasAuctionChange` windows that
[RE-012-node115-transport-owner-corrections](../RE-012-node115-transport-owner-corrections/README.md) moved to orderbook
and action-wire. 13 more owner-table rows (24,970 B) were reviewed and reassigned; they are listed in
[reassigned.tsv](reassigned.tsv) and excluded (see below).

The hourly copy registration (RE-001-node115-exact-copy-registration) re-placed four copy windows that
earlier refreshes counted here: `node115-xcopy-17404d0` and `node115-xcopy-1740580` (evm-rpc),
`node115-dcopy-4e40010` (node-runtime) and `node115-dcopy-422fee0` (orderbook), 1,132 B. The registered owner wins,
so they are no longer counted; the first three are owner-table transport rows and now appear in excluded.tsv.

The exact copies `0x422eac0` and `0x422ecc0` (278 B) are counted above because the registry now places them in
`transport`, but that placement is wrong: they are node115-base `read_from_file` error closures
(`src/node115-base/src/file_read.rs`) called only by `0x422e410` (foundation, `read_from_file<AbciStateDe>`) and
`0x422e730` (evm, `read_from_file<LtHashes>`). The copy registration falls back to its source window's owner when
callers disagree. They are left for that registration to re-place (see review_refs.py output in offline.log).

Owner corrections of 2026-12-24 (registry component field only, byte evidence unchanged): 0x1548bb0, 0x154c700,
0x154ce40 and the copy 0x154f790 are foundation code reached through GOT slots, and 0x5649680 is abci (commits
b83158f658 and 9a0d67eb67); 0x2b69d20, 0x5a6a640 and 0x2c8a330, gossip RPC exchange code, are node-runtime
([RE-012-node115-gossip-exchange-owner](../RE-012-node115-gossip-exchange-owner/README.md)). `0x3f95240`, a `GossipPriorityGasAuctionChange` JSON
decoder whose sole callers are action-wire windows, is reassigned to action-wire.

## Lead review

All 19 owner-table leads and the proved row `0x5649680` were checked against their callers, callees and referenced strings
([review_refs.py](review_refs.py), [review_windows.py](review_windows.py); raw output in [offline.log](offline.log)).
Observations and the inference drawn from them:
- `0x26b0c40` (907 B) is called only by `limited_decode` `0x27005e0` (3 sites). It switches on a niche discriminant
  through a jump table, decrements an Arc and tail-calls core/alloc drops only: compiler drop glue for the decoded
  enum. `0x477cb30` (1,788 B), sole caller the writer delay table `0x476be20`, scans hashbrown control groups
  (`pmovmskb`, 48-byte buckets) and grows a Vec through `RawVec::reserve`: a std collect or extend instance.
  Both are reassigned as dependency code (rust-core, rust-alloc) and are not first-party transport
  ([review_shape.py](review_shape.py)). Inference from shape and callers; no rebuild.

- `0x2b67e50`, `0x2b69d20` and `0x5a6a640` reference `node` crate strings ("could not establish abci stream from",
  "abci_stream send tcp greeting", "send gossip rpc request") and are called only by node-runtime functions. The
  `net_utils` Locations in them come from inlined code. Reassigned to node-runtime. `0x5a48720` and `0x5a48950`
  are drop glue whose only caller is `0x5a6a640` and whose callees are node-runtime drops; reassigned with it (lead).
- `0x5649680` was a proved row (own Location `net_utils/src/rw_lock.rs:110`). It is the slow ABCI engine runner
  builder, reached through slot `0x64ebc98` from `0x5a6bfb0`, and references "SlowAbciThreadPool::new" and
  "compute_write/spawn_slow_abci_driver_apply_block"
  ([RE-008-slow-abci-engine-115](../RE-008-slow-abci-engine-115/README.md)); the lock Location is inlined. Reassigned to
  abci, with `0x4d54eb0` and `0x56419c0`, whose only direct caller it is (lead).
- `0x2aa96b0` and `0x2aac510` are the drop glue of the two consensus connection futures (spawn paths `0x2b13a30`
  and `0x2b13c40`, `node/src/consensus/server.rs:605`), as established by
  [RE-001-node115-connection-reader-drops](../RE-001-node115-connection-reader-drops/README.md). Reassigned to consensus.
- Kept as transport leads: `0x232b9b0` (since registered by transport-p01; only caller the TCP write encode wrapper `0x27013e0`), `0x26a8070` and
  `0x26b0c40` (only callers `limited_decode` instances), `0x25ec850` and `0x50e9340` (only callers report-line
  copies), `0x477cb30` (delay table), `0x5626340`
  (`with_tracking`; since registered as `node115-fp-transport-lock-drop-5626340`), and `0x2ceda40`, `0x2cedc50`, `0x2cedf60` (between registered `net_utils` channel sends,
  called from consensus). These remain inferences: several are drop glue of types owned elsewhere instantiated in
  `net_utils` generics.

## Limits

- The owner table assigns only functions with some evidence. A transport function whose owner is `unknown` there is
  missing from this list, so 241 is not proven to be closed. Generic `net_utils` code instantiated with another
  crate's types is counted only when the registry or the owner table puts it here.
- Direct-call check of that gap ([unknown_callers.py](unknown_callers.py), output in [offline.log](offline.log)): of the
  owner-table functions with owner `unknown` and no window, 2 (3,739 B) now have any direct caller owned by transport, and
  both also have callers elsewhere: `0x2aaece0` (other caller `0x2a9d0a0`; its transport caller is
  `0x2b69d20`, reassigned above) and `0x5642360` (node-runtime callers too). None is added. Earlier runs listed four more
  (`0x5628d20`, `0x5b2d070`, `0x57e44e0`, `0x5a41000`); windows now cover them. `0x5a41000`, the gossip RPC exchange
  future drop, is registered under node-runtime ([RE-012-node115-exchange-drop-owner](../RE-012-node115-exchange-drop-owner/README.md)). Functions reached only through vtables or function pointers are not covered by this check.
- Before review, 11 of the 19 leads rested on the rule "all first-party callers are transport". A
  [hold-out test](../RE-001-node115-fde-component-ownership/README.md) found that rule weak; the review above moved 9 of them. Counting the remaining leads keeps the denominator on the
  larger side.
- Counts move as windows land. Rerun `python3 inventory.py`; `--check` reports whether the committed files are current.

## Reproduce

```sh
git lfs pull
python3 research/work-items/RE-012-node115-transport-function-inventory/inventory.py --check
python3 tools/run_tests.py --only tests/test_transport_function_inventory_115.py
```
