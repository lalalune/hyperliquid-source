# RE-010 · Spot order descriptions at cancellation and closure

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

What does 0x23dbe90 put in a type-three event? This resolves the
description hook in the [cancellation replay](../RE-010-node115-exchange-spot-removal/).
It also compares the separate taker call after a spot order closes.

## Evidence

1. At 0x23d1e84 the removal finalizer calls 0x23dbe90 with the copied
   slot, the book and exchange +0x90. 0x23d1e99 copies 168 bytes.
   0x23d1fd8 writes the input code to record +0x110. 0x23f3de5 skips
   a closed taker's status for kind nine. Otherwise 0x23f3e2b calls
   the same routine, 0x23f3e40 selects the same length and 0x23f3f9c
   writes one. The word at description +0xa8 falls outside both copies.
2. 0x23dbf94 calls 0x3c087b0 through 0x64e5a60 with the base token.
   A side below two selects outcome ID times ten plus side, then
   adds 100,000,000. Both operations saturate. 0x23dc021 subtracts
   the offset for display with the # prefix, so a saturated result
   displays #18446744073609551615. Without a valid mapping pair zero
   takes the nine bytes at 0x7db4e1 (PURR/USDC). Other ordinary
   pairs use @ followed by the internal pair number. The cancellation
   error code still uses a 32-bit external number.
3. 0x23dc0cc..0x23dc0e7 subtracts base size decimals from quote wei
   decimals for the price. Remaining size and original size use
   base size decimals. The 256 binary64 divisors at 0x5ed748 and
   0x60d448 are byte-identical. The three outputs are +0x60,
   +0x68 and +0x88. Zero sizes have separate branches.
4. Slot +0x68 selects N/A for zero and one, Triggered otherwise,
   and a name through the eleven-way table at 0x7cf5b0. The time
   in force is independently copied from +0x10d to +0xa5. Side,
   unspecified size, reduce-only and client ID come from +0xd2,
   +0x10c, +0xc0 and +0xc1. Original order milliseconds at +0xb8
   stay distinct from the 12-byte event time.
5. 0x236a2e0 iterates child IDs. With empty secondary storage
   0x2427470 falls back to the ordinary ID map. It skips missing
   or vacant entries, follows occupied slots without another owner
   comparison and copies 168 bytes of each child in list order.
   Repeated IDs give repeated descriptions.

## Implementation and replay

`src/exchange/src/spot_status.rs` models both records, including
explicit kind input and an acyclic ordinary child list. The common
number calculation in `spot_removal.rs` preserves the 64-bit value
until the consumer selects a representation. `placement.rs` shares
the existing divisor table. See `src/exchange/tests/spot_orders.rs`
for the indexed cancellation and TWAP close checks.

Run `python3 -B research/work-items/RE-010-node115-exchange-spot-description/verify.py`.
The interpreter starts at 0x23d1e51 or 0x23f3de5 with populated
slots and runs through the vector append or skip. It executes the
recursive formatter, outcome lookup and actual name table. Hooks
supply ordinary ID lookup, allocation, memory copy, vector growth
and decimal formatting using the target prefix, arguments and
template. The projection compares strings, IDs, times, flags,
live client ID payload, child records and floating-point bits.
It excludes capacity, addresses, padding and inactive option data.
Raw inputs and outputs are in ignored `work/exchange115/spot-description/`.

1,813 cases matched, including 256 paired decimal extremes, 80
suppressed closures and 2,759 child descriptions. All 28 one-byte
changes altered results. Initial fixtures gave a child a price above
the positive signed key domain and the Rust slab rejected the insert.
Child prices now fit positive signed keys. The parent description
still exercises the entire unsigned width. The broad decimal and
kind combinations test the formatter, without asserting admission.

The Rust child lookup currently covers ordinary resting limit children.
Secondary maps, other child kinds, builder data, propagation through
the event consumer and continuous matching remain separate. No
captured execution or milestone change.
