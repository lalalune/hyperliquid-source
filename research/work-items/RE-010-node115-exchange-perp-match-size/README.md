# RE-010 · Maker and taker size selection

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

How do the two [trade limits](../RE-010-node115-exchange-perp-trade-limits/)
affect a pair of opposing orders? The three entry sites at 0x23ecf75,
0x5902f5b and 0x590acbb call 0x23f5460, 0x5911dd0 and 0x5912740.
These select a clearinghouse from a vector with 0x510-byte elements at
exchange +0x7c8, or +0x1338 in the third layout. The corresponding fee
tracker and network mode are at +0x7d8/+0xb9a and +0x1348/+0x170a.

## Decision

The helper initializes result +0x278 to bit 63 plus 27, +0x298 to
remaining taker lots and byte +0x2a0 to 3. No fill has tag 2 at +0.

1. Zero remaining stops. Identical addresses or two addresses recognized
   by 0x421a520 stop with maker byte 2. These paths make no fee call.
2. 0x23f55bb tests maker +0xc0. When set, 0x44895f0 looks up the
   signed position. Zero or a non-reducing direction stops with byte 1.
   Otherwise clip maker +0xe0 to the absolute position. Byte 1 is set
   only if the position is strictly smaller than **both** order sizes.
   A 20-lot position against 20 remaining keeps byte 3. With 21 left it
   changes to 1. Both candidates are 20 lots.
3. Bound by taker remaining. A zero candidate stops. 0x4487fa0 gets
   a fee using the optional maker builder at +0x78, user at +0xf8,
   inverted side, role 0 and notional one billion. It divides the
   unsigned charge at +0x60 by one billion. 0x23f570c uses this rate
   and the opposing price in a kind-0 trade query. A smaller first
   limit overrides the maker byte with 0 and clips size. Zero stops.
4. Taker builder +0x10, address +0x60, side +0x74 and role 1 go through
   the same helpers. A smaller first limit also replaces +0x298. If
   the second limit is smaller than the candidate, +0x278 becomes
   bit 63 plus 3. Otherwise it becomes bit 63 plus 4. Zero stops.
   A nonzero fill can retain either error. In cases 19 and 21 both
   select 80 lots but the error words differ.

`src/exchange/src/perp_match_size.rs` handles the decision on the
current maker and match entry and queries both live funding accounts.
`lib.rs` exports the method. `tests/trading.rs` checks early stops,
the strict comparison, lookup order and both partial results. The
first test incorrectly compared the public market status, 200, with
event status 20. The repaired test asserts the actual raw reason.

## Evidence and limits

Run `python3 -B research/work-items/RE-010-node115-exchange-perp-match-size/verify.py`
with Rust 1.95.0 and cached dependencies. The static replay follows
each body through the early return or up to 0x23f5875, 0x5912201 or
0x5912b71. It executes both account hash probes, signed position
lookup, fee wrapper and capacity calculations. The 0x3c15ba0 quote is
an input here. The harness checks its user, role, mode, multiplier,
builder pointer and notional. Diagnostic sinks and memcpy are modeled.
Using the first layout at the third entry initially reached the bounds
failure 0x5913006. The +0xb70 shift resolves it.

All 4,350 results match. Each path has 575 unchanged, 86 self-trade,
374 reduction and 415 capacity maker bytes. Taker results include
156 reason-3 and 34 reason-4 cases. All 37 branch and arithmetic
mutations change observed outputs. See records.json for call bytes,
function digests, control outcomes and raw hashes. The regenerable
comparisons are under `work/exchange115/perp-match-size/`.

Byte names describe their selection here. The matching loop's later
interpretation, maker removal, fill writes, settlement, cancellation
and event publication are separate. Fixture users have cross positions
in decoded table 50. No full-scope gate changes.
