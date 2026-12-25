# RE-001 / #3906: foundation, wave 28: placing a waiting trigger order

One function of node #115 (SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`). The rebuilt function has the
size of the whole FDE and equals it in all bytes outside its operands. Its source is `place` in `harness/l1/src/place.rs`.

| Node function | Bytes | Raw-equal | Owner |
| --- | ---: | ---: | --- |
| `0x23fcd50`, place a waiting trigger order | 1,838 | 1,704 | first party |

## What it does

Arguments: result, exchange state, asset, order (0xd8 bytes), user, chain state, event list.

1. An asset other than the one at `+0x110` of the state: error 0x67.
2. The chain state has a map user to number of large orders (`+0xa38`), a limit (`+0xa60`) and a total (`+0xa68`). A user with ten or more
   gets error 0xe0; a total at the limit gives error 0xdf.
3. `0x2a82220` checks the open-order cap of the user. Its error is returned as 0xc8 with the public id of the asset: ids from 10,000 are
   moved up by 100,000, and the result is `u32::MAX` from 99,900,000.
4. The next order id (`+0x38`) is taken, saturating, together with the 12-byte time at `+0x60`.
5. The exchange `asset / 10000` must exist (`l1/src/dex_registry/clearinghouses.rs` 11:29, a panic otherwise). `0x23ddd90` makes the row
   for the event.
6. The order goes into the map of the user at `+0x20` of the account, which is created when missing. An old order with the same id is
   dropped.
7. `0x23fcb20` counts the order with the constant 10.
8. Two events are added: the row with user, time, no linked data and the transaction hash (32 zero bytes when the chain state has no
   index), and one unit variant. The result is the id.

Names of functions, fields and types are inferred.

## What the source form decides

Measured with this harness at 14 codegen units; score = share of equal instructions, stack offsets ignored.

| Change from the harness | Bytes | Score |
| --- | ---: | ---: |
| none | 1,838 | 1.000 |
| `user` declared after `time` in the event record | 1,838 | 0.989 |
| the day of the time is a plain `i32` | 1,838 | 1.000, but `user` and `time` change places in the record |
| the argument and result of the cap check without `let` | 1,808 | 0.989 |
| the hash computed before the record | 1,819 | 0.923 |
| the old order dropped without `if let` | 1,797 | 0.939 |

12 to 16 units give the same body; 4 to 8, 10 and 11 units give other bodies, and 1, 2, 3 and 9 units give no body of similar size. The
forms are sufficient, not proven to be the original text.

## What is checked

- `verify.py --rebuild` builds twice with Cargo 1.95.0, offline, with an empty `CARGO_HOME`; `Cargo.lock` has no registry entry and the
  harness has no dependency outside this directory. Nothing is linked into an executable or run.
- `--self-test` flips one bit of every compared byte and changes operands, extents and digests.
- The panic location is compared by file, line and column, the message and the vtable words (error type: 0x70 bytes, alignment 16) by value.
- 14 of 36 operands are not proven, because the harness has stand-ins or near misses for the callees: the cap check, the row, the count
  function, the hash, map entry, default and insert, and the drops of the error (with its vtable), event and row types.

`harness/asset` is the matched source of packet `RE-004-node115-perp-px-check-wire-id`. `harness/l1/src/rmap.rs` is a copy of
`src/node115-base/src/l1_map.rs`. Build devices, not claims about the node: the unit count, `keep`, `callee.rs` and the variants of the
types that this function does not use. No component gate changes. `offline.log` is the output of
`python3 -B verify.py --rebuild --self-test`.
