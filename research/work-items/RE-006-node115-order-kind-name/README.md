RE-006 node #115: owned order-kind name constructor (0x4497070)
===============================================================

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only: neither the node nor the rebuild is executed. Orderbook, #3915.

What is registered
------------------

One complete `.text` FDE, 0x4497070..0x4497300 (656 bytes), newly registered: a function that
takes an 11-variant order-kind enum by value (tag in esi, payload register rdx never read) and
returns a freshly allocated `String` with its display name.

Observations (target)
---------------------

* The tag indexes an 11-entry jump table at 0x7cf5b0. Entries 0..10 produce "Limit", "Market",
  "Take Profit Market", "Take Profit Limit", "Stop Market", "Stop Limit", "Vault Close",
  "Spot Dust Conversion", "Borrow Liquidation", "Twap Slice", "Trailing Stop Market".
  Short names are written as immediates; the five long ones are copied from .rodata
  (0x7d288d, 0x7d289f, 0x7d28b0, 0x7d28c4, 0x7d28d6).
* Each arm calls `_rjem_malloc` through GOT 0x64df480 and on failure calls
  `alloc::raw_vec::handle_error` through GOT 0x64df498.
* No direct callers. The function is reached through GOT slot 0x64e5a58 (an R_X86_64_RELATIVE
  to 0x4497070) from ten open-order row writers, e.g. 0x23db9b0 and 0x23dbe90 (info-api
  openOrders rendering) and 0x58eb380, 0x58eb9d0, 0x58ec4f0 (orderbook slab rows). A call
  through the GOT means the function is a `pub fn` of another crate than its callers.
* RE-006-i3915-orderbook-ownership-kind-name described the same function at the CFG level
  without a byte claim; the same eleven names are in `src/exchange/src/spot_status.rs`
  (`SpotOrderKind::name`, borrowed `&'static str`).

Source
------

`harness/src/lib.rs`: `pub fn kind_name(k: Kind) -> String` with one `"...".to_string()` arm per
variant, in a library crate called from `harness/src/main.rs`. Variant names are taken from the
strings; `TrailingStopMarket(u64)` carries a payload only to reproduce the (tag, payload)
register pair. Which variant really carries data, and what it is, is not established.

Comparison
----------

The body equals the rebuild outside its 24 relocation fields (560 of 656 bytes raw-equal). The
five string literals are equal, and all 11 jump-table entries, resolved as S + A - P against the
function start, equal the target table. The two GOT callees (`_rjem_malloc`,
`handle_error`) are not checked.

Reproduce
---------

```sh
python3 research/work-items/RE-006-node115-order-kind-name/verify.py --self-test --rebuild
python3 tools/run_tests.py --only tests/test_order_kind_name_115.py
python3 research/work-items/RE-006-node115-order-kind-name/register.py
```

Toolchain: rustc 1.95.0, opt-level 3, overflow checks, ThinLTO, 16 codegen units,
tikv-jemallocator 0.6.0 (vendored; no registry entries in harness/Cargo.lock).
`--self-test` rejects seven damaged copies (extent, start, digest, relocation list, one literal
byte, one jump-table entry, one body byte). offline.log records the run. MIT.
