# RE-006 · Whole calls of the perpetual matching engine

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Issues 3915 (orderbook) and 3919 (exchange). No gate changed.

Do the Rust engines produce the same replies, events and state as the
target's own matching code when both process the same orders on an empty
book? Earlier packets each replayed one part of a placement with supplied
inputs. Here every call runs whole, on state that only the target's code
has written.

## What runs

| Entry | FDE size | Role |
|---|---:|---|
| `0x58fc770` | 7,515 | Ordinary perpetual placement: admission, ID, risk, events. Calls the engine. |
| `0x5901dd0` | 16,153 | Insertion engine (`impl_insert_order.rs`): crossing, TIF, sweep, removal, resting. |
| `0x5911dd0` | 2,415 | Per-maker step: self-trade, reduce-only, size and fee decisions. |
| `0x58e0280` | 1,120 | Recursive cancellation by ID (twin of `0x23cdb30`), called as `0x5573a3b` does. |

`0x58fc770` is called from `0x5598040` and `0x559c760`. It uses the same
exchange offsets as `0x23ea310`/`0x23ebea0`, from which `Exchange::execute_perp_limit`
was reconstructed. The packet drives this copy. The second copy
(`0x5900070`/`0x5909b30`, fields from `0x7c0` up shifted by 0xb70) prints
the same 10,447 lines ([engine copy](../RE-006-node115-engine-copy/)). The
copy at `0x23ebea0` and spot `0x5905cf0`/`0x590da50` are not run.

`replay.py` lays out an empty exchange (`+0x38` next ID 100, clock at
`+0x60`, one-asset DEX at `+0x7c0`, fee tracker at `+0x7d8` with rates
0.00045/0.00015 and remainder address `fe…fe`, priority window 120 s at
`+0xa58`), a clearinghouse with one asset (`ABC`, 2 size decimals, table 50
with 25x), accounts with 100,000,000 cash, an oracle and timed price of
50,000, and an empty 0x120-byte book. All later state (levels, slab slots,
free list, owner records, client-ID maps, positions, leverage index, active
and touched sets, open-order counts, fee totals) is written by the target.
Memory persists across the calls of a sequence. Each call is followed for
real into every FDE it reaches: 240 distinct functions over the run.

### Stubs

Everything else is interpreted. An unlisted call target stops the replay
(`tools/x86_115.py` raises `Halt` on an unmodelled call).

| Target | Stub | Reason |
|---|---|---|
| `memcpy`, `memmove`, `memset`, `memcmp`, `bcmp` (GOT imports) | byte operations | libc. |
| `getrandom` (GOT import) | writes the fixed seeds 123, 987; 16 bytes only | Hash-map seeds. A fixed key keeps the tables reproducible. |
| `0x6355830` malloc, `0x635de30` sdallocx, `0x635a7a0` realloc | bump allocator; free checks the size and fills with `0xdd` | jemalloc internals; a size mismatch stops the replay. |
| `0x4524e40` | records the call | Overflow diagnostic. The replay requires no call; none happened. |

Two decoding gaps of the shared interpreter are filled locally rather than
in `tools/x86_115.py`: `fs:` operands (thread-local block built from
`.tdata`/`.tbss`) and scalar `cmpsd` with all eight predicates, plus 32-bit
`cvtsi2sd`. All relative relocations are applied and `.data`/`.bss` are
writable.

## What is compared

After every operation both sides print the same lines
(`src/exchange/tests/data/whole_call_115.tsv`, 10,447 lines):

* `reply`: success with order ID and resting flag, rejection reason (and
  its payload for ALO crosses and minimum notional), or the cancellation code.
* `fill`: per side owner, order ID, position before and fee; price, lots,
  notional, time and taker side. A protected address's fee word is stale in
  the target (0x421a520 skips the fee step), so both print `-`.
* `change`: type-2 level-change records, 69 bytes after the tag. Bytes that
  the record kind leaves unwritten are masked (`..`).
* `status` (closed order) and `order` (the incoming order's record): owner,
  symbol, description, ID, milliseconds, packed time, three binary64
  values by bits, side, unspecified size, reduce-only, client ID, TIF and
  code. For `order` the code is `1` or `0` and the rejection status.
* `event`: the records the producer `0x5b02270` and `0x58fc770` push after
  the engine's, in their order. See [Event records](#event-records).
* State: next ID, last trade price, book total; each level in price order
  with its FIFO (ID, owner, size, original size, reduce-only and cap, TIF,
  unspecified flag, time, client ID, priority bid); client-ID tracker
  entries; each owner's reduce-only queue; accounts (cash, active, touched,
  open-order count, position size, mode, leverage, isolated balance, table);
  leverage index rows; absolute size, recent OI, fee counters, fee value.

The decoder also checks the target's invariants each time: both link
directions of every FIFO, slot price and side, level totals and counts,
book total, the free list covering exactly the vacant slots, the ID map
against live slots, the owners' slot counts, and the two client-ID maps
against each other. The Rust test `src/exchange/tests/whole_call_115.rs`
runs `Exchange::execute_perp_limit` and `Exchange::cancel_perp_rest` with
the same inputs and prints the lines from public state.

### Sequences

45 directed sequences and 40 random ones (seed `0x5901dd0`), 790
operations (49 of them clock changes), 6,690,229 interpreted instructions. Directed: insertion into an
empty book on both sides, rest without crossing, exact cross, partial fill
of taker and of maker, time priority at one price, a sweep over two levels,
price improvement, self-trade (also with IOC and as the only maker), the
protected-address pair, IOC with and without a cross, front-end and
liquidation market orders, ALO rest and reject, reduce-only takers and
makers (wrong side, flips, caps, trimming, zero size), cancellation (head,
middle, tail, missing, other owner, by a repeated client ID), slot reuse,
repeated client IDs, minimum notional, price band, insufficient margin of
taker and maker, 27 levels (beyond the ring capacity, so B-tree form),
priority bids with IOC and ALO across the expiry window, and clock changes.
Replies: 398 accepted orders, 94 cancellations (code 2 or 0) and 249
rejections: reason 8 (IOC without a fill) 100, 5 (reduce-only) 80, 1
(minimum notional) 35, 6 (ALO cross) 30, 19 (price band) 2, 3 (margin) 1
and 25 (priority bid) 1. Event tags: 600 level changes, 887 type 3, 140
fills (tag 6) with 280 tag 8 records, 647 end markers and 398 tag 10
records, all compared since the event-record decode below.

### Event records

Each placement ends with, per fill, one tag 6 and two tag 8 records, then
the incoming order's record (tag 3), the end marker (tag 3 with `+8` =
`LIMIT+2`) and, if accepted, one tag 10 record. Observations, from the
decoder's checks on all 790 operations (each check is a `require`):

* Tag 6 and tag 8 payloads (record `+8`) hold the fill with `+0x240` and
  `+0x248` swapped (as [RE-004 fill side events](../RE-004-node115-fill-side-events-115/)
  found for `0x5b02270`). Their owners, IDs, positions, fees, price, lots,
  notional, time and taker side print the same `fill` line as the reply's
  fill vector, and their asset word equals the fill's.
* Tag 8: payload `+0x282` is the side (0, then 1); `+0x278` is the oracle
  mark of the asset (the fill's `+0x260` is 0 here); the `r9d` bytes at
  `+0x280`/`+0x281` are 0 and the 33 caller bytes at `+0x283` are `01`
  then zeros in every vector. Tag 6: payload `+0x278` is 1 and `+0x29a` is
  1, the bytes between and after are zero up to `+0x2a4`.
  Correction ([RE-006-i3915-event-record-unwritten](../RE-006-i3915-event-record-unwritten/README.md)):
  `+0x29b..+0x2a4` is written in only 29 of 170 tag 6 records; in the
  others it is dead stack that `0x5b02270` copies with the record (once
  `0x1f4`). `replay.py` now checks tag 6 only to `+0x29b`.
* Tag 10 (record `+8`): a vector with length 0 and capacity 0 or 1, a word
  at `+0x18` that is 0 or 1, the word 3 at `+0x28`, then from `+0x38` the
  same 0xf0 bytes as the order record.
* Not compared: bytes after payload `+0x2a4`, the vector's capacity and
  pointer, and fill bytes outside the `fill` line. Two runs with stack and
  heap filled with `0xa5` and `0x5a` (a one-off check, not in `verify.py`)
  differ in tag 8 records only at record `+0x5c`, `+0x80`, `+0x17c`, `+0x1a0`
  and `+0x27e` (side and fill padding), and in tag 10 records at `+0xae` and
  from `+0x12a`. The tag 10 to order-record equality is within one run.

Lines: `event fill j`, `event side j k mark`, `event end`, `event open f`.
The Rust test prints them after the sweep's removals and before `order`
(`end` and `open` after it), the mark from `oracle_prices`, and `f` = the
length of the map of cancelled makers at result `+0x18`, cloned at
`0x58fe013`. Here only self-trades cancel makers (32 of 398 records). The
earlier reading as a self-trade flag was wrong, see
[`RE-006-i3915-builder-orders`](../RE-006-i3915-builder-orders/README.md).

## Result

**All 790 operations print identical lines** after the Rust changes below.
Before them, once the test glue was corrected (per-user cash, event order,
cancel code), 9 of 776 operations still differed (findings 1 and 2) and the
repeated-client-ID sequence stopped with `InvalidLayout` (finding 3). Two
directed sequences for finding 2 were added afterwards. The findings:

1. **Rejection after a sweep keeps its maker removals.** An IOC or market
   order that crosses only its owner's orders (or protected-address orders)
   gets reason 8, but the self-trade makers are already unlinked. The
   target emits their removal and status (code 9) before the rejection
   record. `PerpInsertion::Rejected` dropped them. It now carries
   `removals` and `statuses` (`src/exchange/src/{perp_order_ids,perp_remainder}.rs`).
2. **Unlinking leaves the reduce-only queue alone.** After a cancellation
   or a self-trade removal of a reduce-only order the owner's queue (owner
   record +0x18) still holds the ID until the next reconciliation after a
   fill drops missing orders. `Book::unlink_resting_slot` removed it at
   once. It no longer does (`src/node115-orderbook/src/matching.rs`); the
   reconciliation at `perp_reduce_queue.rs` already skipped missing IDs.
3. **A repeated client ID rests.** The target accepts a second order of the
   same owner with the same client ID, keeps both, and points both maps at
   the newer order. Removing the displaced order leaves the newer entry.
   `Book::append_resting` returned `DuplicateCloid`, which the exchange
   turned into `InvalidLayout`. It now overwrites, and removal deletes the
   entry only if it names the removed order. No caller above `0x58fc770`
   filters repeated IDs either, so `Book::insert_order` no longer rejects
   them ([engine copy](../RE-006-node115-engine-copy/#client-ids)).

Differences resolved in the test glue, not in the engine:

* `0x58e034d` sends another owner's order to the missing-order exit at
  `0x58e055e`; both return 0. Rust distinguishes `WrongOwner` from
  `NotFound`; the test maps both to 0. The distinction has no counterpart
  at this boundary.
* The crate has no builder for the incoming order's record. The test uses
  `PerpOrderStatus::describe` and, as the target shows, keeps the Limit
  description for a liquidation-market order (Market only for front-end
  market), the rule already known for rejections.

## Controls

* Mutation sweep: every conditional jump executed by ten probe sequences
  in the four entries was inverted, one at a time, and the probes rerun.

  | Function | Jumps | Lines change | Replay stops | No change |
  |---|---:|---:|---:|---:|
  | `0x58fc770` | 22 | 5 | 9 | 8 |
  | `0x5901dd0` | 144 | 57 | 66 | 21 |
  | `0x5911dd0` | 14 | 6 | 8 | 0 |
  | `0x58e0280` | 14 | 4 | 4 | 6 |

  With the event checks two more jumps are detected than before (158), and
  some inversions now stop at an event check instead of changing lines.
  (Correction: `0x59047af` counted as a stop before. Its inversion only
  changed tag 6 bytes from `+0x29b`, which are dead stack in most records
  ([RE-006-i3915-event-record-unwritten](../RE-006-i3915-event-record-unwritten/README.md)),
  so with the corrected tail check it changes nothing.)
  The 35 unchanged addresses are listed in `records.json`; they are not
  shown to be equivalent, only unobserved by these probes. Three named
  inversions must change the lines: the owner comparison at `0x5911ea4`,
  the protected-address test at `0x5911ec7` and the maker reduce-only test
  at `0x5911f37`.
* `edited_vectors_are_detected` changes eleven committed lines (fill lots,
  maker fee, FIFO size, removal code, record kind, queue, tracker, cancel
  reply, a side record's mark, a tag 10 flag, swapped fills) and requires exactly the edited operation to fail.
* `tests/test_whole_match_call_115.py` replays four sequences against the
  committed lines, inverts `0x5911ea4`, and edits one line.

## Limits

* One asset on the main DEX, cross margin, no builders, no triggers, no
  TP/SL children, no peers, mode 0. Spot and the `+0xb70` copy are not run.
* The account map, the leverage-index map and the fee tracker start with
  the entries the build writes; other exchange fields stay zero. Behaviour
  that depends on them (vaults, sub-accounts, fee tiers, open-interest caps,
  halted assets, account gates) is not exercised.
* Fills report the Rust `PerpFillFees::charges[i].net` against the target
  word at side `+0xb0`; the other fee fields are compared only through cash,
  the fee value and the counters.
* The comparison is behavioural. It is not evidence of byte equivalence of
  any function, and the Rust test glue (event order, `order` record) is
  written from these observations.

## Reproduce

```sh
P=research/work-items/RE-006-node115-whole-match-call
python3 -B $P/verify.py            # replay, vectors and records must not drift (about 4 min)
python3 -B $P/verify.py --save     # rewrite vectors, records.json and replay.log
python3 -m unittest tests.test_whole_match_call_115 -v
cargo +1.95.0 test --offline --locked --manifest-path src/exchange/Cargo.toml --test whole_call_115
(cd $P && shasum -a 256 -c MANIFEST.sha256)
```

`replay.log` lists instructions per sequence and the executed functions.
