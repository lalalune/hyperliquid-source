# RE-012-i11361-l4-snapshot-replies: the files of a fileSnapshot request, byte for byte, and the failures that answer null

- Component ID: RE-012 `hl-node` APIs on synchronized state ([#11361](https://github.com/lalalune/hyperliquid-source/issues/11361)).
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: based on `origin/main` `4ed323e5e1`. The meaning of the order fields
  comes from [the snapshot file](../RE-012-i3929-l4-snapshot-file/README.md); the encoders are identified in
  [the row and book encoders](../RE-006-i3921-l4-snapshot-serialize/README.md).
- Claim status: observation for `observations.txt` and `vectors.json`; inference where labelled.
- Scope included: `/info` `fileSnapshot` with an `l4Snapshots` request: its file as JSON and as
  MessagePack, `includeL4Details`, and what a failure does.
- Scope excluded: `referrerStates`, trigger orders, child orders, spot and outcome books, every progress
  gate. No byte window is registered.

## Question

`hl-node` refused `.rmp` files and `includeL4Details`, and answered 500 when a file could not be written.
Its test and its code disagreed about an unknown coin since #18230. What does #115 do?

## Observations

`verify.py` interprets `0x273bd20` whole on a modelled state: the coin lookup, the walk over the price
levels, the rows, the sort by name and both writers, 140 functions in all.

- **Failures are dropped.** `0x22b6cd0` and its twin with details `0x22b7d50` return nothing. An
  unknown coin (`0x22b72e8`, error 0x68, or 0x156 for an unknown DEX), a coin of more than 100 bytes
  (`0x22b72aa`, 0x158) and a file that cannot be written (`0x22b7219`) end in a dropped error. The reply is `null`
  with status 200 in every case ([null reply](../RE-001-i11361-w24-filesnapshot-null-response/README.md)).
  So #18230 was right about an unknown coin.
- **Directories are made.** The writer calls `0x15020f0` on the path first, then the staged write
  `0x15024a0`. For `/dev/null` it calls neither.
- **MessagePack.** A name that ends in `.rmp` gives the same tree with structs as maps and the shortest
  integers: `rmp_serde::to_vec_named`.
- **Details.** `includeL4Details` wraps each order as `{"dbOrder": <order>, "priorityRate": <u32 or null>}`.
  The rate is the optional `u32` at order +0xd8. A rate of 0 is `0`, not `null`.

## Implementation and checks

- `src/hl-node/src/l4_snapshot.rs` writes both formats and the details, and answers `null` for the three
  failures. The file is staged and moved with the existing `node115_db::db_home::publish`. The rate
  comes from `Book::order_priority`. `compute-l4-snapshots` writes `.rmp` too.
- `src/hl-node/tests/l4_snapshot_files.rs` places the orders of `vectors.json` in a node and sends 64
  requests over loopback HTTP: with and without a coin, users, trigger orders, details, height, as JSON
  and MessagePack. All 64 files equal those of the target code.
- Three expectations of `tests/wired_info_routes.rs` and one of `tests/perp_orders.rs` were refusals that
  #115 does not make; they moved or went.

```sh
p=research/work-items/RE-012-i11361-l4-snapshot-replies
python3 -B $p/verify.py | diff -u $p/observations.txt -
CARGO_TARGET_DIR=work/target cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test l4_snapshot_files
bash $p/controls.sh
```

`verify.py` rejects three one-byte changes to the target and `controls.sh` rejects five source faults.
`offline.log` holds the results.

## Limitations

- Served, not interpreted: the allocator, `memcpy`, `memcmp`, `bcmp`, `0x15020f0` and `0x15024a0`. The
  last two have their own packets
  ([atomic write](../RE-009-atomic-write-115/README.md)).
- The modelled books hold resting limit orders only. `hl-node` still answers 500 for a listed coin when an order has
  children, when trigger orders are requested and exist, and when a book has no market.
- `hl-node` keeps no spot pairs and one DEX, so it treats every other name as unknown.
- `hl-node` also prints a failed write to stderr. #115 was only seen to drop the error.
- That the command line of #115 writes the same `.rmp` bytes as `/info` is inferred from the shared
  writer `0x26a6650`.

Next question: the file of a `referrerStates` request (`0x231e880`, state +0x14e0).
