# RE-001 / #3906: foundation, wave 32: the waiting orders a price sets off

One function of node #115 (SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`). The rebuilt function has the
size of the whole FDE and equals it in all bytes outside its operands. 55 of its 61 operands are proven; the six others are listed
below. Its source is `Book::triggered` in `harness/l1/src/triggered.rs`.

| Node function | Bytes | Raw-equal | Owner |
| --- | ---: | ---: | --- |
| `0x23fdb60`, collect the orders set off by a price | 3,764 | 3,523 | first party |

First party: it reads the node's own order book layout and carries panic locations in `l1/src/dex_registry/clearinghouses.rs` (11:29)
and `l1/src/clearinghouse/oracle/oracle.rs` (433:18).

## What it does

Input: the order book of one asset and the list of exchanges. The result is empty if either side of the book is. Otherwise it holds the
orders to fire, the middle of the best bid and ask, the oracle price and the asset. The exchange is `asset / 10,000`, the oracle row
`asset % 10,000`.

- **Trigger orders** fire when the oracle price reaches their level, from above or below. An order with a parent never fires here.
- **Trailing orders** need a size. Each call moves the stored best price if the oracle price is better and price times size is at most
  `u64::MAX / 10`. The trigger price is the best price less (sale) or plus (purchase) an amount or a share in units of 1/100,000. The
  limit price is set 10 % beyond the trigger price, rounded to the price step. The order fires once the oracle price reaches the trigger.
- **Reduce-only orders** count with at most the size of the position they reduce, and with 0 if there is none to reduce.

The orders come back sorted by that size, smallest first; equal sizes keep their order.

Names of functions, fields and types are inferred.

## What the source form decides

Whether the harness still gives the exact body after one change:

| Change from the harness | Exact |
| --- | --- |
| none, at 5, 6 and 8 units | yes |
| any other unit count from 1 to 16 | no |
| `mid()?` instead of `mid().map(..)` around the body | no |
| both sides of the book tested with a short-circuit `or` | no |
| size, side and flag read where they are used, not copied out first | no |
| last test of a trailing order returned directly | no |
| the user of a row borrowed, not copied | no |
| the local `asset` instead of `self.asset` for the position | no |
| rows of three fields instead of a size and a pair | no |
| `L1Map::iter_mut`, `account` or `position` marked `#[inline]` | no |
| hash of a user not inlined | no |
| indexmap 2.7.1 instead of 2.10.0 | yes, but its panic location is 716:26 and the node has 762:26 |

The forms are sufficient, not proven to be the original text.

## What is checked

- `verify.py --rebuild` builds twice with Cargo 1.95.0, offline, with an empty `CARGO_HOME`; `Cargo.lock` has no registry entry.
  Nothing is linked into an executable or run.
- `--self-test` flips one bit of every compared byte and changes operands, extents and digests.
- Operands: constants by value, panic locations by file, line and column, callees by their own bodies outside their operands or by a
  registered body.

**Not proven**, because the harness body of the callee differs from the node's:

| At | Destination | Callee |
| --- | --- | --- |
| `+49` | `0x22f6370` | best bid and ask, a stand-in |
| `+204`, `+3671` | `0x44e0810` | drop of the error type; only its size, alignment and variant `0x156` are modelled |
| `+3587` | `0x648c5f8` | vtable of the error type: size and alignment agree, its two functions differ |
| `+2244` | `0x2891f50` | price step of an asset, a stand-in |
| `+2981` | `0x5962770` | `RawVec::grow_one` for rows of 40 bytes: other inlining |

The static at `0x64fda80` is named in `plan.json`, not proven by its content.

`harness/l1/src/l1_map` is taken from `src/node115-base/src/l1_map.rs`; indexmap, hashbrown and equivalent come from
`src/node115-risk-spot-hold-release/vendor`. Build devices, not claims about the node: the unit count, the split into two crates,
`keep`, `other.rs`, `users.rs`, and `#[no_mangle]` on `Trigger::hit`, which stands for a function in another unit. No component gate
changes. `offline.log` is the output of `python3 -B verify.py --rebuild --self-test`.
