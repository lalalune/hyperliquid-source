# RE-010 · Stored trigger and trailing order status

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

What status is emitted after [secondary order removal](../RE-010-node115-exchange-perp-trigger-cleanup/)?
Files are `src/exchange/src/{perp_stored_status,perp_trigger_cleanup,perp_remainder,lib}.rs`
and `src/exchange/tests/trading.rs`. The cleanup comparison driver now
constructs the typed rule. Its 490-case replay still matches its original
target and records. The ordinary path returns stored cancellation
statuses in the same order as the removals.

## Observations

1. At 0x23cf34c the finalizer copies the 0xd8-byte value already erased
   from the owner's map. Tag 2 advances the body by eight bytes and
   selects 0x23de9f0. Otherwise 0x23ddd90 handles the unshifted body.
   Both scale the limit at +0x90 by 10^(6 - size decimals), take the
   timestamp at +0x98, reduce-only flag at +0xa0, client ID option at
   +0xa1 and side at +0xb2. The size option at +0/+8 supplies both
   size fields, scaled by 10^size decimals. TIF byte +0xa5 is 5.
   The first six names at 0x4497070 come from the jump table at
   0x7cf5b0, selected using the word at +0x48.
2. For tag 2, +0xb8 supplies the trigger price. 0x23dec39 XORs +0xc1
   with the side. Set chooses "above", clear "below". The template
   at 0x43697b places "Price " first. The same scaled number is stored
   at description +0x80. +0x92 is the inverted size-presence bit.
   The driver pairs the market/stop choices with description indices
   2 through 5. It does not infer a name from the +0xc0 byte alone.
3. Otherwise 0x2d39480 formats activation +0xc8 (zero "immediate"),
   retracement +0xb8/+0xc0 and best +0xd0 (zero "waiting"). Nonzero
   activation has "above" for asks, "below" for bids. The price variant
   scales the distance by the price divisor. The fraction variant first
   divides by 100,000, then multiplies by 100 for the percent string.
   +0x92 is always zero.
4. 0x23ddf54..0x23de159 computes the numeric trailing threshold. No
   best price gives zero. For absolute amounts, a bid adds, mapping
   overflow to zero, and an ask subtracts with a floor at zero. For
   fractions, the factor is 1 plus the amount divided by +100,000
   on bids or -100,000 on asks. After multiplication by the best price,
   0x63efe40 rounds to nearest with half ties away from zero. The
   unsigned result saturates and has a minimum of one tick. The
   decimal conversion happens last.

## Offline comparison

Run `python3 -B research/work-items/RE-010-node115-exchange-perp-stored-description/verify.py`.
The x86 interpreter enters at 0x23cf34c with a removed record and
stops at 0x23cf75a after the 696-byte event append. The 790 fixed and
771 trailing records include both sides, all seven decimal exponents,
optional sizes, zero activation or best, integer and rounding boundaries,
non-main DEX indices, empty and long symbols, and client IDs. Fifteen
single-byte controls produced distinct outputs. The linked trading
test also checks two "Stop Limit" statuses and "Price above 5.1".

Compared fields include event tag, three strings, the six numeric
words at description +0x60..+0x8f, flags, active client payload, TIF,
event time, owner and status. The allocator, copy, free and formatting
runtime are supplied. For condition text the replay consumes the
target's literal pieces and normalizes each formatted number to its
binary64 bits in decimal on both sides. This verifies the exact operands
and punctuation and leaves final decimal digit rendering unverified.
Rust exposes the typed condition and formats its numbers via Display.
Inactive bytes and padding are omitted. The symbol and order name are
compared as raw bytes. Inputs and raw projections are retained under
ignored `work/exchange115/perp-stored-description/`.

The status type represents a trigger with equal current and original
sizes and absent TIF by construction. The driver projects those invariant
fields. Scope is childless records with valid metadata and no auxiliary
vector at +0x58. Creation, activation, children still present at
description time, mixed slab/map links and other order names are open.
No node process ran and no milestone changed.
