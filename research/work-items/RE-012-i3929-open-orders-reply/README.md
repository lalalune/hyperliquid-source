# RE-012: the replies to `openOrders` and `frontendOpenOrders`

- Component: `info-api`, integrated in `src/hl-node`; issue #3929 (RR-10).
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base commit: the parent of the commit that adds this packet.
- Status: static analysis and an implementation for resting perpetual orders. The
  target was not run, so no reply of #115 was compared. No gate is requested.

## Question

`hl-node` answered both requests with a local object that held raw integers and an
asset number. What does #115 send, for which orders, and in which sequence?

## Observations

Addresses are ELF virtual addresses. `check.py` tests the ones marked with *. The
handlers come from [info-query-links](../RE-001-node115-integration-20261217/info-query-links/README.md).

| Part | Finding | Address |
| --- | --- | --- |
| Body | A bare array of rows in both cases* | `0x2eaeea0`, `0x2ead460` |
| `openOrders` row | `coin`, `side`, `limitPx`, `sz`, `oid`, `timestamp`, `origSz`*, then `reduceOnly` only if true* and `cloid` only if present* | `0x2f143b0` |
| `frontendOpenOrders` row | The 16 keys of the [L4 snapshot row](../RE-012-i3929-l4-snapshot-file/README.md), in the same sequence*. `tif` and `cloid` can be `null`* | `0x2f15790` |
| Relation | `openOrders` copies its fields from the same full row* | `0x231da00`, `0x2f142a0` |
| Collector | One function serves both requests* | `0x2b7c4b0` |
| Orders | Trigger orders* and resting orders* of the user, with no filter between them. So `openOrders` lists trigger orders too | `0x2367170` |
| Sequence | Sorted by timestamp, then order ID*, and then reversed*: the latest comes first | `0x2c6f300`, `0x26d3f40` |
| `dex` | Empty is the first DEX*, `ALL_DEXS`* is all of them, and an unknown name is error `0x156`* | `0x2b7c4b0`, `0x446af70` |
| `dex` length | More than 100 bytes is error `0x158` | `0x297aeac`*, `0x2a3dafb` |
| First DEX | Its list also has the orders of the spot books | `0x2c6f425` |

Read but not implemented: at most 100 orders are collected for the address with
20 bytes of `0xff` (`0x2c6f37e`), and by `frontendOpenOrders` for the addresses that
`0x421a520` accepts. Neither limit is applied here.

## Implementation

`src/hl-node/src/open_orders.rs` makes the rows with the code of the L4 snapshot.
The HTTP status and text of an error are local. A request gets 500 instead of an
incomplete list if the user has

- an order in a book without a stored market, which includes every spot book,
- a trigger order, because the local ones do not record their market, or
- an order with child orders.

A test of the old reply stated that a trigger order appears only in
`frontendOpenOrders`. The collector contradicts that, so the statement is gone.
Tests that use books without a market now read `webData2`, whose reply is still local.

## Checks

`python3 -B research/work-items/RE-012-i3929-open-orders-reply/check.py` compares the
anchors with the target and shows that each rejects a changed byte.

`tests/perp_orders.rs` restarts an engine with orders from a signed block, asks over
HTTP, and compares whole replies with text written from the table above.
[offline.log](offline.log) has the results, seven deliberate faults that each fail
that test, and a run of the [container sync check](../RE-012-i3929-container-sync/README.md)
on an image built from this source.
