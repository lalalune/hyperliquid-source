# RE-006 · Second perpetual placement family and repeated client IDs

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Issues 3915 (orderbook) and 3919 (exchange). No gate changed.

Two questions left open by the [whole-call replay](../RE-006-node115-whole-match-call/):

1. Does the second copy of the placement call and insertion engine
   (`0x5900070` → `0x5909b30`) behave like the first one, which the Rust
   engine was checked against?
2. Does any caller above `0x58fc770` reject a repeated client ID before the
   engine sees it? The engine itself accepts one.

## 1. The engine copy

### Static comparison (`pairs.py`)

`pairs.py` decodes both FDE bodies with Capstone and walks every direct
call whose target differs between the two families. A pair counts as a
*shifted copy* when both bodies have the same number of instructions and
every difference is a call to another pair, a jump or RIP-relative operand,
or a displacement that grows by exactly 0xb70.

| Original | Copy | Instructions | Displacements +0xb70 |
|---|---|---:|---|
| `0x58fc770` placement | `0x5900070` | 1,393 | 0x7c8 0x7d0 0xb9a |
| `0x5901dd0` engine | `0x5909b30` | 2,996 | 0x7c0 0x7c8 0x7d0 0x7d8 0x968 0xa58 0xa70 0xb98 0xb99 0xb9a |
| `0x5911dd0` per-maker step | `0x5912740` | 445 | 0x7c8 0x7d0 0x7d8 0xb9a |
| `0x58e0280` cancellation | `0x58e0fa0` | 270 | - |
| `0x559c760` caller of the placement | `0x559d110` | 189 | 0x3ac8 0x3ad0 (books) |

The walk from the four roots (`0x58fc770`, `0x58e0280`, spot `0x5905cf0`,
spot `0x58fe4d0` and their copies) reaches 33 pairs: 30 shifted copies, one
pair whose only other difference is `add rbx, 0xb9b` against `add rbx,
0x7c0` on a different object (`0x55a07e0`/`0x55a12e0`, `rbx` also reads
`+0xb0`/`+0xb8`, a vector of 0x158-byte rows), and two pairs of different
length (`0x54df920`/`0x54e03e0` 580/600 instructions, `0x5580d10`/`0x55806e0`
532/304). None of these three is reached by the replay below.

Observation: every exchange field from `0x7c0` up sits 0xb70 bytes higher
for the copy, and the fields below (`+0x38` next ID, `+0x60` clock,
`+0x3f0`) stay. `src/clearinghouse/src/asset_mark.rs` already names the two owners
`ExchangeDexes` (clearinghouses at `+0x7c0`) and `WideDexes` (`+0x1330`)
from the mark readers. Unknown: which exchange type uses the wide layout.

### Replay (`copy_replay.py`)

`copy_replay.py` reuses the world, readers and sequences of the whole-call
packet (`replay.py` gained a `SHIFT` and entry attributes, 0 and the
original entries by default; its own check still prints the same lines and
mutation counts). The world for the copy puts the fields from `0x7c0` up
at `+0xb70` and fills the 0xb70 bytes in between with `0xa5`. Any read of
those bytes stops the run.

Result, from `copy_replay.log`:

* All **85 sequences, 790 operations and 10,447 lines** that the copy prints
  equal `src/exchange/tests/data/whole_call_115.tsv` (sha256
  `9b82eafb…dd74c8`, including the event records), the vectors that `Exchange::execute_perp_limit` and
  `Exchange::cancel_perp_rest` already match in
  `src/exchange/tests/whole_call_115.rs`.
* 240 functions and 6,690,229 instructions, the same counts as the original
  family. No function of the original four was executed; the 13 executed
  pairs are all shifted copies.
* No read touched the skipped bytes.

Controls (each on the self-trade sequence):

| Change | Outcome |
|---|---|
| The copy on a world with the fields at the original offsets | stops (unmodelled indirect call) |
| Jump `0x5912814` inverted (the copy of the self-trade test `0x5911ea4`) | lines differ |
| Jump `0x5911ea4` inverted (original only) | same lines: the copy does not run it |

What this proves: on these sequences the second family computes the same
replies, events and state as the first, so the existing Rust comparison
covers both. It does not cover the functions the sequences never reach.

## 2. Client IDs

Observations:

* The two lookups of the client-ID tracker, `0x4716950` (owner) and
  `0x4716730` (client ID), are called only from `0x23e7280`, `0x23e7940`,
  `0x2c6ad70`, `0x55f77c0`, `0x55f8530`, `0x58f9270` and `0x58f9900`.
  `0x55f77c0` resolves an ID or client ID and then calls the cancellation
  `0x5573810` with code 2; it is the cancel path.
* The order path is `0x5561980` (14,115 bytes) or `0x5862ea0` →
  `0x55f7090` → `0x5593810` → `0x559c760` → `0x58fc770`. None of these
  calls either lookup, and none contains an inline hash probe (`pcmpeqb`
  or `pmovmskb`): 0 in 2,446, 407, 342, 326 and 189 instructions. The
  other callees of `0x5593810` (`0x4ef4480`, `0x4ef46d0`, `0x582c0a0`,
  `0x5588d90`, `0x5588670`) read per-user state at `+0x968`/`+0x9b0`;
  `0x4ef46d0` probes the user map at `+0x9b0`, not a book.
* The order-rejection texts near `0x7c6bd9` and `0x7dc696` ("Order has
  invalid size", the post-only and IOC texts) contain no text about client
  IDs. The only client-ID texts are serde names and "A nonzero cloid is
  required for each order".
* The whole-call replay places a second order with a repeated client ID;
  it rests and the tracker points at the newer order.

Inference: node #115 does not reject a repeated client ID on placement.
The tracker keeps the newest order; cancel by client ID reaches that one.

Change: `Book::insert_order` (`src/node115-orderbook/src/matching.rs`) no
longer returns `DuplicateCloid`. Tests updated:
`src/node115-orderbook/tests/integration.rs` (a repeated client ID rests
and takes the tracker entry; cancel by client ID reaches the newer order),
`src/node115-orderbook/tests/adversarial_matching.rs` (the duplicate case
removed from the admission-order table) and `src/hl-node/tests/perp_orders.rs`
(the block with two equal client IDs is now accepted: orders 102 and 103
rest).

Unknown, not changed: `Book::from_open_orders` still refuses two rows with
the same owner and client ID, a state the target can produce. Rebuilding it
needs the serialized tracker (`cloid_tracker`), which that function does
not take.

## Reproduce

```sh
P=research/work-items/RE-006-node115-engine-copy
python3 -B $P/pairs.py                                     # the pair table (seconds)
python3 -B $P/copy_replay.py --log $P/copy_replay.log      # replay, controls, records.json (about 30 s)
python3 -B -m unittest tests.test_engine_copy_115
```

Check run for this packet: `python3 -B
research/work-items/RE-006-node115-whole-match-call/verify.py` (unchanged
output, `ok 9b82eafb…`), the Rust suites `node115-orderbook`, `exchange
--test whole_call_115` and `hl-node --test perp_orders`.
