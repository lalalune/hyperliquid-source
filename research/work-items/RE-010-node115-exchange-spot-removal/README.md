# RE-010 · Spot order cancellation and hold release

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

What changes before the next [shortfall cancellation](../RE-010-node115-exchange-spot-preprocess/)?
This follows 0x2bb36b2 through the ordinary 0x2c31ae0 wrapper including
the call to release the outstanding reservation.

## Binary findings

1. 0x2c31b20 indexes the 0x120-byte book by pair. 0x23cdf70 checks
   ID, occupancy and all 20 user bytes. At 0x23ce2dd it copies the
   child IDs before any unlink. Recursive calls at 0x23ce34d attempt
   those IDs in vector order with the original code and owner.
   Child errors do not prevent the parent call at 0x23ce383.
2. 0x23d0600 calls 0x23d3af0 for the peer, detaches from the parent,
   removes the ID, refreshes priority via 0x23fea20 and unlinks the
   slot. At 0x23d1b83 it marks the old slot free. The following
   record (2,3) defines the same offsets as the
   [perpetual removal](../RE-010-node115-exchange-perp-removal/).
   The spot stride is 712. The size subtracted from book +0x118 is
   slot +0xe0. 0x23d1e84 calls 0x23dbe90. The next record has tag
   three, description at +16, clock at +0xf0, owner at +0xfc and
   the finalizer byte at +0x110.
3. After a hit in the user's slot set, 0x23d23c1 erases the slot and
   0x23d23fe calls 0x23f6a30. At 0x23f6aef the user +0x20 count
   decrements if positive. 0x23d2032 saved the remaining size for
   the later 0x23d2490 call through 0x64e5a50 to 0x3c0daf0.
4. 0x3c0db13 uses the same 0x3c479c0 conversion as the shortfall
   check. Product overflow skips the token entirely. On a present
   amount the writer looks up the balance, calls 0x3c003c0 for
   the user and token even for zero, then subtracts from hold at
   +8, reporting borrow and storing zero on underflow. The total
   at +0 is unchanged. For 11 of 21 lots left at price 50,000 the
   bid releases 550,000. With three extra wei decimals the ask
   releases 11,000 instead.
5. Even a miss appends the (3, signed minimum + 2) terminator before
   0x241a3c0. 0x2c31bd9 maps result two to 0x1a2. Missing or foreign
   ordinary orders return 0xc9, reason zero and the external asset
   from 0x46aae30. For indexed pair sides the packed number is
   100,000,000 + 10 times the outcome ID + side. Unrepresentable
   numbers give the unsigned 32-bit maximum.

## Rust and checks

`src/exchange/src/spot_removal.rs` handles the ordinary cascade using
a work stack, rejects cycles in malformed input and returns removals
in finalizer order. `perp_removal.rs` shares the peer and level record
writers. `trading.rs` retains the error payload. `placement_accounts.rs`
and `spot_preprocess.rs` connect the shortfall pass to the ordinary
placement wrapper. The wrapper needs the handler clock for the
counter write. `tests/spot_orders.rs` covers an already removed child,
a subsequent independent order, a surviving ask, released funds
visible to the market and persistence after rejection. The direct
account classes that admit this pass bypass the keyed rate windows.

Run `python3 -B research/work-items/RE-010-node115-exchange-spot-removal/verify.py`.
The replay uses the wrapper, recursive lookup, unlink, counter,
conversion, external ID and release bodies. It supplies small map
and tree operations, an absent secondary order map, allocation,
copying, inactive priority, the event consumer, diagnostic sink,
a description with an ID marker and balance lookup. It observes
the credited-token call as set membership. Fixture books start
with eight occupied slots on two levels. The comparison includes
reply fields, live level record bytes, finalizer codes, book and
level totals, queue links, parents, peer and child IDs, user count,
balance, token set and underflows. It also checks event ordering,
count, time, owner and terminator in the target projection.

1,042 cases matched, with 146 misses, 2,168 removals and 839 borrow
reports. All 24 one-byte controls changed outputs. An initial edit
at 0x46aaeb7 changed the overflow path only and was invisible on
outcome 41. The ordinary subtraction at 0x46aaeae distinguishes it.
Raw streams are in ignored `work/exchange115/spot-removal/`.

This establishes the ordinary single-owner resting path. Secondary
map removals, special tag ten bookkeeping, description contents,
builder payloads, storage internals, timed variants and downstream
event consumption require separate checks. The placement wrapper
returns only its reply. The direct cancel API exposes the removal
sequence for consumers. No node execution or milestone credit.
