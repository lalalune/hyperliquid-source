# RE-010 · Linking a resting spot order

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

What gets stored after a [successful reservation](../RE-010-node115-exchange-spot-rest-risk/)
when the price level and account already exist?

## Observations

* 0x23f30b3..0x23f3290 stages a 0x110-byte slot. The live
  remainder from R14 goes to +0xe0. The requested size from
  stack +0x60 goes to +0xe8. The ID is at +0xf0. 0x23f32f5
  receives a negative key for bids and a positive key for asks.
* At 0x23f39be the selected level goes through [priority refresh](../RE-010-node115-exchange-perp-priority-expiry/).
  With no priority, 0x23f3a7a appends at the tail. 0x23f3a82
  initializes the ordinary cursor if absent. For priority,
  0x23f3a15 and 0x23f3a22 find an insertion neighbor by ID and
  amount. Without a result 0x23f3a9e uses the ordinary cursor.
  0x23f3af1 links the slot and 0x23f3b18 and 0x23f3b65 update
  the priority index and ring.
* Both sites call 0x23cd700. The quantity increases book and level
  depth with saturation and overflow diagnostics. 0x23cd834..0x23cd85e
  writes tag two, an optional following ID, remaining quantity,
  limit, asset index, ID, owner and side. 0x23cd87b uses a 712-byte
  stride. The initialized prefix agrees with the [perpetual
  record](../RE-010-node115-exchange-perp-append/), whose stride is
  696. A free slot takes precedence over growing the slab length.
  0x23cd956..0x23cda32 repairs endpoints and neighboring links.
* 0x23f3b78 indexes ID to slot, 0x23f3bc0 indexes an optional client
  ID, and 0x23f3c25 adds the slot to the user's set. 0x23f3c62
  calls 0x23fcb20, incrementing account +0x20 with saturation.

## Rust and offline evidence

`src/exchange/src/spot_append.rs` implements `append_spot_rest`
for already reserved limits. The two live prefix writers share
`append_record` in `perp_append.rs`. The spot test in
`src/exchange/tests/spot_orders.rs` follows the original balance
through reservation, append and cancellation with an existing hold.

Run `python3 -B research/work-items/RE-010-node115-exchange-spot-append/verify.py`.
The static interpreter starts at 0x23f30b3 and stops at 0x23f3ceb.
It reuses the pinned scalar comparison, memory copy, exact integral
round and index boundaries from the perpetual packet. The spot
level and user lookups return preallocated rows. The ID, client,
user-set, account and diagnostic boundaries record their arguments
or supply storage. The priority routines, link writer, slab
selection, aggregate and count arithmetic run from the ELF.
Each sequence operates on one fresh level at one instant with
a 120-second priority window and preallocated capacity.

The live projection covers book and level totals, level and user
counts, diagnostics, slot membership, client ID, original and
remaining lots, flags, priority, timestamp, both links and the
record prefix. An absent following ID is projected as zero, with
Rust checking the corresponding bytes are unknown. The other
inactive bytes, record suffixes and internal pointers are omitted.
`records.json` pins FDE and projection hashes, call bytes and all
20 detected mutations. Raw inputs and comparisons remain in
`work/exchange115/spot-append/`. See `validation.txt` for offline
checks including the separate perpetual replay.

736 sequences agree across 3,975 inserts including 2,609 priority
orders, 1,916 insertions before a neighbor, 1,936 client IDs and
675 reused slots. This establishes the primary insert path only.
Timed copies, new-level storage growth, reduce-only rows, outer
events, matching and paired books remain separate. No milestone
or whole-function equivalence claim follows.
