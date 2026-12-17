# RE-006 #3915 · Perpetual priority input at insertion

Orderbook, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Extends the tag trace in `6e59d193153396ad0c81e04f9b4c3a995e01ce4e`
upstream to the batch and joins the [clock evidence](../slab-clock/)
at `95c14c72bfc3d2b86f01918274d775d9fa827f23`. Source revisions in
[before.log](before.log) and [after.log](after.log).

## What reaches the level?

For prepared limit rows (+0x19 equal to 2) on this successful ordinary
perpetual route, the optional queue input is **None for Na and P(0)**.
Only P(1..=100000000) can yield Some(bid), in raw u32 units. This is
conditional on the other checks passing. Neither a zero payload with
tag one nor a reserved u32 maximum represents absence here.

[Selected bytes](static.log) use ELF VAs and post-prologue stack offsets
local to each frame. [Controls](controls.log) decode signed jump tables
and the shared divisor. No operand masks.

1. At 0x2c168f1 RCX is saved via RBX and +0x100. The call at 0x2c16c95
   passes this batch in RSI. 0x2e4193d loads its +0x50 qword into XMM1.
   MOVSD here copies bits. Even the spill at +0xa0 reloads before
   0x2e41a0f writes +0x88 relative to +0x38. At 0x2c28f70 this becomes
   +0x200 relative to +0x1b0. Thus 0x2d4181f reads the original
   [grouping](../../RE-010-node115-order-batch-handler/) and +0x54 bid.
2. Saved dwords +0x2c/1c survive the delay check and become +0x150/154.
   For group 3, unsigned bid >= 100000001 takes 0xb6 at 0x2d41c3d
   if reached. Zero skips positive-bid authorization. The 0x6105b8
   table routes 0 and 3 to 0x2d41bdb. Positive bids after the balance
   comparison at 0x2d421ae also converge there via 0x2d42417.
   The success qword at output +0x58 gives +0xc8/cc from base +0x70.
   At 0x2c29069 these go to +0x168/20 for dispatch via 0x60a768.
3. The delay calculation at 0x3bf0728 on its fractional path and the
   [balance calculation](../../RE-010-node115-exchange-priority/)
   at 0x2c2ee3e each divide the zero-extended bid by 100000000.0.
   One unit therefore contributes 1e-8 to that fraction. Neither
   quotient replaces the input. At 0x2c29666 the low dword is
   (group == 3 && bid != 0), the high dword still the raw bid.
   A synthetic Na payload of 99 demonstrates why testing the high
   dword alone before grouping is wrong.
4. The exchange pointer from handler RSI travels via R15, clone RCX,
   R8 and consumer RSI to +0x18. In the +0x70 wrapper argument,
   +0x28 is exchange and +0x40 points to the pair. 0x231b2ac and
   0x231b2b0 place them at +0x18/30 relative to +0x18. The collector
   sends exchange in RSI and the pair by pointer at +0xa0 in RDX's
   object. It explicitly zeros +0x48 at 0x27034b8. The next frame
   moves +0x48 and the dereferenced pair through +0x1d0/220 into
   +0x158/1a8 relative to +0x110. This pointer passes on the stack
   (0x198 + 6 pushes + return address = 0x1d0). All three calls to
   0x2c3cb80 supply exchange in RDX and this pointer in RSI.
5. At 0x2c3cd21 R9 is exchange, R8 points to the copied zero guard
   and pair at +0x50. The signed guard at 0x23ea8de therefore permits
   loading ECX even for P(0). The tag itself is zero in that case.
   0x23ea90b forwards R8D unchanged. 0x23ee1cf saves both dwords
   in the slab input at +0xd8/dc. Only tag one reaches the priority
   map and ring, both using the original +0x74 value.
6. The [pretrade](../../RE-010-node115-exchange-perp-pretrade/) TIF
   table at 0x5ec788 makes IOC immediate. For priority, tags 2..4
   fail at 0x23ec663. ALO requires no cross, exchange +0xa70 enabled
   and reduce-only clear. The inverted immediate flag goes to +0x200,
   then +0x7b0 + 0x88 and +0x6f8 + 0x88 through two 0x90 copies.
   Zero at +0x780 bypasses rest at 0x23ede29. Thus among these five
   tags only qualifying ALO can rest with priority.

## Rust boundary and limitations

For an admitted ordinary batch, exchange/src/placement_gate.rs maps
Na to zero and P to its payload. perp_pretrade.rs keeps request.bid
and context.now.unix_millis() in PerpRiskOrder. At the pending order
one can supply the optional bid by filtering zero and retain the early
timestamp. perp_order_ids.rs as_book_request() carries only the latter
of these two inputs. A caller constructing PlacementRequest directly
must separately establish grouping and admission.

0x23ea4a8 and 0x23ee127 sample the same exchange +0x60 triple at
different times. A fresh OrderContext.now can provide the packed
words via ExchangeTime::words() if current at insertion. Equality to
the earlier sample remains unproved. The load at 0x23ee23e passes
exchange +0xa58 straight to expiry in seconds, including present zero.
There is no missing-field selection at insertion. The [decode default](../window-init/)
applies upstream. State provenance decides which value is live.
Exchange in orchestrator.rs and InsertOrderRequest expose no such
window. Next trace a live decoded window into the placement callback.
No claim about spot, other grouping arms, other callers, helper closure,
target execution, byte equivalence or gates.

## Offline replay

Run from repository root after make doctor verify and make index fde-index.
Python 3.12.3 and binutils 2.42. FDEs only bound decoding. The checker
projects selected branch fields and overrides four fields in memory.
The Rust probe uses a disposable copy of the existing test fixture.
Some(0) is deliberately injected as a counterexample. It jumps the
ordinary slot and enters the ring. A zero window with Some(1) instead
expires the cursor before insertion. These are queue tests, not a
runtime replay of the caller. Cargo logs retain hashes, commands and
results, omitting dependency warnings. No implementation changed.

```bash
set -e
d=research/work-items/RE-006-node115-priority-level-and-books/producer
w=work/producer3915
mkdir -p "$w"
bash "$d/static.sh" > "$w/replay"
cmp "$w/replay" "$d/static.log"
python3 "$d/check.py" > "$w/controls"
bash "$d/probe.sh" >> "$w/controls"
cmp "$w/controls" "$d/controls.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
echo 'RE-006 #3915 Linux x86-64'
git rev-parse HEAD
sha256sum artifacts/node/115/hl-node src/{exchange,node115-orderbook}/Cargo.lock src/exchange/src/{perp_pretrade,perp_order_ids,placement_gate}.rs src/node115-orderbook/src/{matching,priority_level}.rs
cargo +stable -V
rustc +stable -V
export CARGO_TARGET_DIR="$PWD/work/producer3915/target"
set -x
cargo +stable test --locked --offline --quiet --manifest-path src/node115-orderbook/Cargo.toml --test priority_expiry -- --test-threads=1
cargo +stable test --locked --offline --quiet --manifest-path src/exchange/Cargo.toml --test trading --test placement -- --test-threads=1
```
