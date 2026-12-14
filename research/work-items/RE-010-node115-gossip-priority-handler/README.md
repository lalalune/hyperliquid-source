# RE-010 · Gossip priority bid

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3`. Independent MIT code.
Only static reads of the pinned ELF and synthetic interpreter fixtures.
No captured process, network request, auction, key or chain action.

## Question

Which failures precede payment in arm 80, which price wins and which
fields persist? Implementation in `src/action-dispatch/src/gossip_bid.rs`
and the `accounts.rs`, `selection.rs` and `lib.rs` bindings. The integration
tests live in `tests/handler_admission/gossip_bid.rs` under the same crate.

## Observed instructions

* The tables at 0x609f00, 0x60a360 and 0x927b08 route index 80, tag
  0xd6. Wrapper 0x2c16020 retains the incoming key in r12 and calls
  0x285d2e0 at 0x2c16327. The inner routers call 0x285d2e0 and 0x5344330.
  Both bodies read a slot at action +0x30 before checking the option
  at +8 and amount at +0x10. The unsigned bound is exclusive
  0x0ccc_cccc_cccc_cccc. Error 0x154 carries the slot, or 1 for overflow
  of a present amount. The option uses the low bit. Length >=16 returns
  0x158 with a reference to +0x18. The shared reader 0x167ccb0 must return
  a low success bit and consume all input. Remaining or invalid bytes
  return 0xbe. The shifted result is four octets in memory order.
* 0x2c32660 and 0x5575080 select exchange +0x38e0. The high-bit-only
  sentinel gives 0x197. Missing slot gives 0x198. Rows have stride 0x50.
  At 0x3be5790 a nonzero first byte returns 0x18c. Otherwise 0x14c2c50
  multiplies +0x10 and +0x18 as milliseconds, saturating overflow.
  0x1628f50 packs CE days. A bad date reaches 0x1567a50 and the unwind
  path through 0x64df6a0. A time before the start gives 0x18d. For
  later times 0x162a290 produces normalized seconds and nanoseconds.
  Conversion uses two binary64 terms, multiplication by 1000 and rounding
  at 0x63efe40. The [earlier suffix](../RE-014-price-core-115/README.md)
  at 0x3be586d rejects a start below the floor with 0xc4. The quote
  decays toward the floor and a late bid can still win.
* Price greater than a present cap yields 0x18e. At 0x3bf4fa0 a carry
  or a sum of hold and price above total yields 0x18f. Both write price,
  token and zero. The reservation at 0x3bf4b00 checks token bounds even
  when the price is zero. Its failure reaches 0x28b5328 or 0x537d2a8
  with only the 0x18f tag initialized.
* 0x28b5120 and 0x537d0a0 write the completed flag and price before the
  call to 0x3bfa910. The debit releases the reservation without changing
  entry notional. The fee word under exchange +0x5b0 saturates on carry.
  0x3fbb2a0 selects 0x3fbb38e via table 0x7bf998 index 20. The observed
  route drops the temporary token and recipient allocations. The slot
  receives byte 1 at +0x40 and four IP bytes at +0x41.

## Implementation choices and limits

The typed slot contains only accessed fields. Unavailable auctions use
None and an enabled empty list is distinct. The clock uses the existing
non-leap-second Moment domain. InvalidAuctionTime represents the native
fault, and InvalidReference or Truncated signals malformed detached data.
The Rust path uses the original key, the existing spot ledger, an IPv4
parser with full consumption and the existing scalar quote. It omits
temporary allocation, formatting, context hashing for the dropped event
and diagnostics. It assumes consistent token metadata and normalized
clocks. No adjacent auction lifecycle or byte identity is claimed.

The action needs the exact post-round helper. The offline metadata command
in validation.log failed because `src/node115-price-core` only exposed
a direct-rustc no_std library. A local manifest points to its unchanged
lib.rs. Cargo added that single dependency to the dispatch, exchange and
node locks offline. The scalar library still passes its frozen rows.

## Offline replay

Python 3.14, Capstone 5.0.7, rustc 1.95.0. Run from the repository root.

```
python3 -B research/work-items/RE-010-node115-gossip-priority-handler/verify.py
cargo test --offline --locked --manifest-path src/node115-price-core/Cargo.toml
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml
cargo test --offline --locked --release --manifest-path src/action-dispatch/Cargo.toml
```

The verifier binds 22 whole FDEs and 13 relative slots. It interprets
both handlers for 1,366 inputs with matching output and persistent
writes. 34 immediate mutations must change the result. Hash and container
lookups use hooks for one user, one ring balance and one fee entry.
The bid uses a zero context flag. Allocation and release, token name,
discarded errors, diagnostics and the formatted date failure are modeled.
The Rust test independently drives admission with an alias and compares
the fixture. It also checks a missing user on a free win and a retry.

cases.tsv contains hex input bytes, index, cap flag and value, slot count
(-1 disabled), completed flag, period, bucket, start, floor, token, Unix
seconds, nanos, initial total, hold and fees. Outputs are status (0
success, -1 date fault, -2 reservation rejection), error payload, paid
flag and value, IP flag and little-endian word, total, hold and fees.
replay.log reports instruction counts per FDE and validation.log has
filtered offline build and test output. The interpreter does not execute
the captured artifact as a native process.
