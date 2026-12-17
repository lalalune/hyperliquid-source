# RE-010 · Maker size, incoming progress and outcomes

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

What does the 0x23ebea0 caller do with one maker decision after
[settlement](../RE-010-node115-exchange-perp-distribution/)?
Rust scope is `src/exchange/src/perp_fill_size.rs` and the FIFO
lookup, slot size and two totals in `src/node115-orderbook/src`.
The exchange test uses the first of two resting orders with decreasing
IDs at the same price and follows partial and exact fills.

## Native sequence

0x23ecda9 takes book +0x118 for the total. 0x23ecf13 reads the head
option at the start of the level. Slot indices are checked against
book +0x90, with stride 0x110 from +0x88. Tag two is vacant.
The [removal trace](../RE-006-node115-book-level-removal/) identifies
price at +0xb0 and side at +0xd2.

0x23ed1d7..0x23ed27a starts after the 0x278-byte fill copy to
stack +0xcd0. 0x23ed1ec subtracts fill lots from maker +0xe0.
0x23ed233 calls 0x25da3e0 with RSI from +0xf18, the fill's global
asset at +0x248. 0x25da3fb returns early if size is unchanged.
Otherwise the new size is written, and the
[replacement prefix](../RE-006-node115-level-change-record-handoff/)
is appended with tags two and two to the 696-byte record vector.
The row carries old and new sizes, price, asset, ID, user and side.

0x25da4ae subtracts the old size from the book total. 0x25da4dc
adds the new size. 0x25da4ed and 0x25da50e repeat this on level
+0x70. Each step saturates independently. A total of 50, old 100
and fill 40 yield 60 with a diagnostic. The prior direct subtraction
gave 10. 0x23ed240 subtracts filled lots from remaining and 0x23ed269
adds to traded, also with separate saturation.

After intervening fill processing 0x23ed5d3 appends status zero to
the 32-byte list for a maker whose size is now zero. 0x23ed67b stores
the fill price at book +0x108. 0x23ed6be appends a fill record.
0x23ed6d7 and the no-fill path at 0x23ed113 select table 0x5ec79c.

| Maker byte | Destination | Additional write |
|---|---|---|
| 0 | 0x23ed6e7 | 32-byte status 2 |
| 1 | 0x23ed771 | 40-byte cancellation 10 |
| 2 | 0x23ed7ea | 40-byte cancellation 9 |
| 3 | 0x23ed8e9 | None |

The first three also append to the per-user ID list at 0x23ed8d9.
The full-fill status and maker decision are independent at this
boundary. Some synthetic combinations cannot arise from sizing.

## Checks and exclusions

Run `python3 -B research/work-items/RE-010-node115-exchange-perp-fill-size/verify.py`.
The static interpreter follows both selected regions and the actual
0x25da3e0 on a non-null level. Of 2,410 decisions, 1,682 have fill
inputs. Compared fields include both totals, quantities, last price,
the first 77 bytes of the size record, active status and cancellation
fields, queued ID and diagnostic count. The fill copy is checked
against its source. The saved records include 17 detected mutations.
The interpreter models copies, log calls and per-user vector lookup
with preallocated capacity. No target process ran. Raw comparisons
remain under ignored work.

The replay resumes at 0x23ed5d3 with maker and book pointers restored.
It excludes the intervening fee attribution and collector work,
allocator growth and padding. The integrated Rust method handles a
single ordinary best maker, using the caller's current remaining size
and fee records. The special retry branch, continuation across linked
orders, final unlink and resting remainder require separate checks.
