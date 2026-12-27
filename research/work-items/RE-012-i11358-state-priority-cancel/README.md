# RE-012 · #11358 · Cancelling priorities in restored books

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `b159dbbb2f30ae9589c9a330d19d026e622ba795`. Addresses are ELF VAs.
Component is hl-node state-file replay with the order-book priority index.

## Question

Which entries survive cancelling an order at a price level that still has
priority state? The previous [state-file replay](../RE-012-i11358-state-file-cancels/README.md)
refused both orders with `P` and levels with any `p` or `q`.

## Static observation

[verify.py](verify.py) uses the earlier packet's MessagePack reader and
instruction interpreter. It sets `locus.msc.apw`, order rates, the sorted
priority index, queue and cursor at the 52,000 ask in its synthetic
`orders.rmp`. It checks that each of the six inputs round-trips through
the #115 reader and writer. The account and order IDs are supplied as test
data. No signature generation, external connection or capture execution.

The interpreter follows admission `0x54848e0`, cancellation and the named
writer `0x5480950`. [steps.tsv](steps.tsv) records the account B orders,
times in milliseconds, returned rows and SHA-256 of each whole output.
The Rust tests construct the same state via typed fields, cancel orders
through the block plan, encode and decode the ledger between steps and
compare each resulting file including balances, tracker rows and links.

| Case | Observed distinction |
| --- | --- |
| live | Removing 102 drops its priority key. Its timestamp stays queued. |
| boundary | At 999 ms the first priority is live. At 1,000 ms the ordinary cursor expires. |
| cursor | Cancelling the ordinary cursor before expiry advances it to its successor. |
| expired | A stored priority rate can outlive both indexes. |
| queue | With no ordinary cursor, due entries drain in time order, including the already cancelled key. |
| cutoff | The oldest priority need not be the highest. Removing its live key also retires the better-ranked prefix. |

The [unlink continuation](../RE-006-node115-order-unlink-level/README.md)
describes the exact-key helper `0x4de02d0`. Flipping the conditional branch
at `0x58e00f7` from JE to JNE in the interpreter leaves 102 and 103 in the
index after cancelling 102. The result still says `0x1a2`, but the file
digest changes. The analogous flip at `0x58dfd97` in the other copy leaves
this file unchanged. No target bytes are written to disk.

## Spot and scheduled cancels

[spot.py](spot.py) adds two equal-rate orders on each side of a spot
book with a two-second priority interval. It keeps the live perpetual
level too. [spot.tsv](spot.tsv) records five actions and two scheduled
removals. They use fresh copies of the same synthetic file for the two
groups. The named writer round-trips that file before the first step.

The first client-ID cancel takes order 120 from the ask at 60,000 and
keeps 118 at the same rate. Both time entries remain. The numeric retry
of 120 gives `0xc9`. Orders on the bid side use the negative price key.
Flipping the branch at `0x58dfd97` now keeps both 118 and 120 in the
sorted map, with the same `0x1a2` reply and the same chronological queue.
Changing the other copy at `0x58e00f7` leaves this file unchanged. This
is the reverse of the outcome on the perpetual book.

The scheduled group calls `0x2bf9910` after the clock updates. Rust
advances an empty block, calls `Orders::cancel_all` and reloads the
ledger before comparing the entire file. Neither side inserts a new
deadline or advances the period guard. This isolates the scheduled
removal from deadline selection. No byte ranges are masked.

## Implementation and limits

The named-book update follows the expiry and unlink rules in
`node115_orderbook::priority_level`. The local ledger needs the rounded
priority interval after restart. Its representation is a local format
choice. The original named checkpoint keeps the supplied floating-point
value. A legacy ledger with active priorities but no saved interval must
stop before guessing a window. No reconstructed code window or gate is
claimed. The comparison covers one perpetual book and one spot book
with synthetic times. Other DEXes, outcome books, trailing stops
and replay of a recorded network checkpoint remain open.

## Reproduction

Linux x86-64, Python 3.12.3, rustc 1.95.0. From the repository root, offline
with the pinned #115 files and dependencies available, run

```sh
p=research/work-items/RE-012-i11358-state-priority-cancel
python3 -B "$p/verify.py"
python3 -B "$p/spot.py"
cargo +1.95.0 test --offline --locked --message-format short --manifest-path src/hl-node/Cargo.toml --lib state_orders
sha256sum -c "$p/MANIFEST.sha256"
```
