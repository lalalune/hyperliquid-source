# RE-006 #3915: node #115 client-ID tracker states that order rows do not determine

Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Runs the target's placement `0x58fc770` and cancellation `0x58e0280` in
`tools/x86_115.py` with the world of
[RE-006-node115-whole-match-call](../RE-006-node115-whole-match-call/).
It changes no acceptance gate.

## Question

`Book::from_open_orders` (used by `src/hl-node/src/ledgers.rs` to restore
books) rebuilt the client-ID tracker from the order rows: every row with a
client ID took the entry, and a repeated `(owner, client ID)` was refused.
The whole-call replay showed that #115 rests orders that repeat an owner's
client ID. Can the target's tracker be recovered from the rows alone?

## Observations

From `probe.log` (`probe.py`, three sequences, owner A, one client ID):

* `newest_cancelled`: A bids 100 at 49000, then 101 at 49001. The tracker
  names 101. Rows are stored best bid first (101, 100), so "last row wins"
  gives 100. `cancel A 101` then leaves 100 resting with **no** entry.
* `newest_filled`: the same, but B's sell fills 101. 100 rests with no entry.
* `older_at_better_price`: 100 at 49001, 101 at 49000. The tracker names
  101; cancelling 101 leaves 100 with no entry.

So in two of the four two-order states and all three one-order states the
tracker differs from what the rows imply. The rows alone cannot restore it.

From `sweep.log` (`sweep.py`): in the 32 functions the cancellation runs and
the placements do not, 167 conditional jumps were inverted one at a time.
Five keep the entry `101` while removing order 101:
`0x434dcb7`, `0x434dcc4`, `0x434dcd8` in `0x434dca0` and `0x4717af2`,
`0x4717b37` in `0x4717ae0`. Twelve others in `0x4e37a10`, `0x4ef4010` and
`0x58e0280` stop the whole cancellation (order and entry both stay); 88
inversions stop the replay, 59 change nothing and 3 change other lines.

Static reading of those two functions (disassembly, not executed beyond the
sweep): `0x4717ae0` finds an owner's row by the 20-byte address (rows of
0xa0 bytes, single-row fast path at `+0x88`). `0x434dca0` takes that row,
looks up the order ID in a first map (compare at `0x434dcd4` against element
`+0x18`), and if present removes it and then removes the element's 16-byte
client ID from a second map (`+0x40`/`+0x48`) without comparing an order ID.
The only caller found is an indirect slot at `0x64e5a40`.

## Inference

The tracker holds, per owner, an order-ID to client-ID map and the reverse.
Cancelling an order whose ID is no longer in the first map (because a later
order took its client ID) leaves the entry alone; cancelling the order that
holds it removes the entry. This matches the Rust guard in
`Book::unlink_resting_slot` (entry removed only if it names the order), which the
whole-call replay already compares on its sequences. How a repeated placement
updates the first map is not read here.

The serde field-name lists of `Book` in `.rodata` (`0x5c9bf8`, `0x5ed264`,
`0x937c56`: `halfs`, `oid_to_key`, `cloid_tracker`, `bod`, `asset`, ...)
name the tracker as its own field, so the target's own state carries it
rather than rebuilding it. The byte format of that field is not established.

## Change

* `src/node115-orderbook/src/matching.rs`: `Book::from_open_orders` no
  longer refuses a repeated `(owner, client ID)` (the later row takes the
  entry, as `rest` does). New `Book::cloid_entries` and
  `Book::set_cloid_entry` (which only accepts a resting order of that owner
  with that client ID).
* `src/hl-node/src/ledgers.rs`: a new last section stores, per book, the
  tracker entries that differ from what the rows imply, `(owner, (client
  ID, Some(oid) | None))`. Empty when the rows determine the tracker, so
  earlier checkpoints keep their bytes. Decode refuses an entry that names
  no such order. This is the project's own checkpoint format, not the
  target's serialization.
* Test `repeated_client_ids_and_their_tracker_survive_a_round_trip`
  rebuilds the `newest_cancelled` states, checks that the rows alone give
  entry 100 in both, that the stored bytes give 101 and then no entry, and
  that a forged entry (order 102) is refused.

## Not established

* The tracker's serialized form in the target (field order, map encoding).
* Spot books, and owners with more than one repeated client ID.

## Reproduce

```sh
P=research/work-items/RE-006-node115-cloid-tracker-restore
python3 -B $P/probe.py --check                 # replay equals probe.log
python3 -B $P/sweep.py > /tmp/sweep.log        # about 2 min; equals sweep.log
python3 -m unittest tests.test_cloid_tracker_restore_115 -v
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib ledgers
(cd $P && shasum -a 256 -c MANIFEST.sha256)
```
