# RE-010 · Timed perpetual price levels

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which resting orders may a new priority bid pass as the level ages?
This extends the [append](../RE-010-node115-exchange-perp-append/) and
[removal](../RE-010-node115-exchange-perp-removal/) paths. Changes are in
`src/node115-orderbook/src/{priority_level,matching}.rs`,
`src/exchange/src/{orchestrator,perp_append,perp_removal,perp_remainder}.rs`
and the exchange trading tests.

## Target observations

* 0x23ee23e loads the f64 at +0xa58. The call at 0x23ee8fd
  passes it alongside the selected level, packed time, slab and
  length. The removal at 0x23cf954 calls the same 0x23fea20 before
  unlinking. The two rounding sites 0x23feaa1 and 0x23ff101 reach
  0x63efe40 via slot 0x64e1890. Both multiply seconds by 1000, round
  to nearest with ties away from zero, map nonfinite results to zero,
  and clamp to unsigned milliseconds. The packed times truncate to
  milliseconds and negatives floor at zero. Deadlines saturate.
* On entry the cursor at +0x20/+0x28 is discarded if out of range
  or vacant. If live, 0x23ff20f..0x23ff227 compares its slot timestamp
  at +0xb8 plus the window against now. At equality the order becomes
  protected. The cursor follows next links until finding a newer order
  or the end. Once it advances, 0x23ff3ce..0x23ff4a3 clears both the
  bid index and the chronological ring. Existing links stay in place.
* Otherwise 0x23fec1d reads the oldest 32-byte ring entry. The packed
  timestamp starts at +16. 0x23fed46 stops on a future deadline.
  Each expired head is popped and its key removed via 0x2dcd040.
  A miss skips the prefix scan. On a hit 0x23fef10..0x23fef58 drains
  keys with larger bids or equal bids and lower IDs. Those entries
  can be younger. Their timestamps remain in the ring until due.
  This preserves precedence of the whole prefix through the expired
  order. A cancelled order can leave a stale timestamp without
  protecting that prefix. The slot's original bid remains available.

## Checks and limits

Run `python3 -B research/work-items/RE-010-node115-exchange-perp-priority-expiry/verify.py`
from the repository root with the offline Rust cache. The verifier
checks the pinned ELF, FDE hashes and edges, replays 815 sequences
(4,910 insertions), and compares each insertion successor, final
slab links, cursor, sorted keys and slots, and chronological IDs,
bids and timestamps. The target took 667 full resets, 1,515 timed
key removals including misses and 234 additional prefix removals.
The 18 byte controls include equality, expiry arithmetic, prefix
ordering and stale keys. An initial subtraction edit on case 1 and
a stack offset edit on case 5 had unchanged outputs. Cases 0 and 4
respectively distinguish these edits and are retained in records.json.
Raw input, target and Rust streams are in
`work/exchange115/perp-priority-expiry/perp.{inputs,target,rust}`.

The interpreter follows the [insertion harness](../RE-010-node115-exchange-perp-append/)
with actual round, flat search and removal code. It preallocates
flat storage after reset, stubs deallocation and binds two further
scalar predicate-5 instructions. Ring times use the epoch day plus
999,999 submillisecond nanoseconds. The comparison projects times
to milliseconds, cursor and links to optional indices and ignores
allocation details. No masking of live fields. The Rust test checks
the 999/1000 ms cancellation boundary on both ordinary and bid orders.
The standalone removal method uses block time and the integrated sweep
uses order time. Seed priority_window_seconds from the input state.
None assumes a refreshed snapshot. Tree paths, allocator behavior,
loading the setting from persisted state and a continuous binary replay
across cancellation remain open. No acceptance gate changed.
