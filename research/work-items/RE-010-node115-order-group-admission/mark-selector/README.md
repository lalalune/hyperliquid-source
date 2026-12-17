# RE-006 #3915 · Orderbook mark selection and limit dispatch

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base b492e37dbe5b1d1859eaae474e52c64144c0f5f2. Independent Rust in
src/node115-order-group-admission/src/conversion.rs extends the prior
lookup-client-id continuation. Input rows must agree with Converted::scale.

## Evidence

Change types: non-ui

Proof of change: The caller previously stopped before the DEX check.
Converted::price_route now distinguishes both cold exits, passes the mark
to trigger processing and produces the optional limit check or rejection.
ELF VAs below use text offset VA minus 4096 and rodata offset VA.

* In the 0x517b760 FDE, 0x517b897..0x517b909 gives the market index
  and local remainder. The same reciprocal at 0x5aed7f8 divides by
  10000. Replay bounds the rounding error over u64. The call at
  0x517bb70 checks the separate length +0x4640 and forms a 512-byte
  row from +0x4638. Its returned pointer is overwritten before use.
  The market saved at 0x517bb18 supplies +0x158 length and +0x150
  pointer, indexed by local remainder with stride 96, mark at +32.
  Cold calls at 0x5aed85a and 0x517c01c are represented by errors.
* Row +9 equal to 2 skips trigger conversion. The low byte from row
  +0 survives through rsp+0xe0 then rsp+0x50. The signed relative
  table at 0x91d1ec selects 0x517bbdd (10), 0x517bcb1 (1), repeated,
  then 0x517bccf (store word 0x85). Selector 5 is an unsupported
  premise in Rust. No native invalid-tag behavior is claimed.
* 0x517bcbc compares size step against raw size. With exact division
  the check runs iff lots are nonzero. 0x517bd9f..0x517be10 places
  max(price,mark), price, internal asset, lots, weight and 20 user
  bytes in order for 0x5b00f70. Field names are inferred.

Test results: Run from root
`bash research/work-items/RE-010-node115-order-group-admission/mark-selector/check.sh`.
15 tests per debug and release profile, Clippy, 30375 static projections
per profile (5497875 serialized bytes equal), seven altered operand,
table or condition controls detected. Synthetic bounds and unsupported
selectors include probes outside valid production layouts.

Runtime logs: [offline.log](offline.log) contains raw instructions,
FDE ranges, table, versions, counts and source/input hashes. Only Rust
reconstruction ran. No dependency changes, byte masks, compiled identity,
registration or gate. DEX cleanup, panic behavior, market ownership and
the check body remain external. Next recover trigger and price tick errors.
