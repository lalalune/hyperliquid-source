# RE-001 #3917: 30 L1Map retain functions rebuilt with their predicates

Component `bridge` worker packet for issue #3917. The functions belong to `l1-shared`, `staking`, `consensus`,
`foundation` and `bridge` code; `functions.py` gives the component per function. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result

The hybrid map `L1Map` (a `VecDeque` of rows, or a `BTreeMap` in the capacity niche) has one `retain`. Each use
compiles to a `VecDeque::retain_mut` (or `retain`) body and a `btree_map::ExtractIf::next` body with the predicate inlined.
`probe/` (MIT) states 14 predicates; 19 compiled bodies from 12 of them equal 30 complete #115 FDEs, 25,595 bytes, outside their
relocation operands. No function is raw-equal: 244 operands are bound one by one in `records.json`.

| Probe function | Predicate | #115 functions |
| --- | --- | --- |
| `drop_listed_rows` | `!set.contains(k)`, 88-byte value with drop glue | 0x24c08f0 0x24c10a0 0x57f0a90 0x57f2020, 0x239c260 0x239c580 0x51506d0 0x51509f0 |
| `keep_listed_users` | `set.contains(k)`, 32-byte value | 0x24c26d0 0x57f1080 |
| `reset_amounts` | `v.amount = 0; v.open != 0` | 0x24c0ee0 0x57f0120 |
| `drop_default_entries` | `!is_default(v, user, k, ctx)` | 0x454f450 |
| `drop_listed_ids` | `!set.contains(k)`, `u64` keys | 0x454f190, 0x3877d60, and the whole `retain` 0x3ce8df0 |
| `expire_into_set` | `t < cutoff`, then `set.insert(user)` | 0x57f0840, 0x5151060 |
| `expire_at` | `cutoff >= t` | 0x454eeb0, 0x38781c0 |
| `expire_after_300s` | `now >= t + 300 s` | 0x454f870, 0x3878630 |
| `expire_by_closure` | deadline closure kept out of line, 24-byte rows | 0x24c1690 0x24c3a60 0x57f14a0 0x57f1690 |
| `drop_listed_subscribers` | `!set.contains(k)`, value holds a sender handle with drop glue | 0x57f1880, 0x5151e00 |
| `expire_pending` | expiry closure kept out of line, value holds an `L1Map` | 0x57f1d60 |
| `expire_votes` | `now > t` and (`done` or `now >= t + 86400 s`) | 0x3877970 (map arm only) |

## What decided the shapes

* `retain_mut(|(k, v)| f(k, v))` in the deque arm, the predicate passed on unchanged in the map arm.
* `expire_into_set` copies the key before it compares the time.
* The two expiry predicates touch a lazily built static (0x64f01c0, initialiser 0x1568de0, which reads the process
  arguments) and use nothing of it. The check must sit in a small function of another module of the same crate. Written
  inside the closure, the deque fields are reloaded in each round; from another crate the static goes through the GOT.
* `expire_votes` touches the static only on the `done` path and states the deadline as `now < t + 86400 s`; the
  other spellings flip the comparison or move the touch.
* `expire_by_closure` and `expire_pending` call their predicate as `call(env, &row)`: a predicate this large is not
  inlined into the deque body.

## Limits

* Type, field and function names are inferred. Rows are known by size, offsets and drop behaviour only.
* `is_default` (0x448b970) and `insert` (0x51d3430) are out-of-line stand-ins: their calls are compared, their
  bodies are not. The row and tail drops are bound to the four observed addresses, not compared here.
* The closures at 0x24a8510, 0x24a7ef0, 0x57d3eb0, 0x57d44d0 and 0x57d4af0 are stand-ins: the call is compared, the
  closure bodies are not. The same holds for the slice drops 0x57d8c40 and 0x57d7420. The sender handle, the vote
  action and the tally are layout stand-ins (8, 0xb0 and 0x80 bytes). The deque body of the vote map (0x4550620)
  does not match yet: #115 keeps the key and value drops out of line.
* Functions with the same compiled body cannot be told apart by type. `set.contains` and `!set.contains` differ in
  the deque body but not in the `L1Map::retain` body.
* Ownership comes from callers: staking expiry 0x3c35fe0, 0x4de0e50 and 0x4de15e0;
  `foundation` subscriber lists under the lock scope 0x4f28c80; `consensus` 0x5a722f0; the vote map through its
  `retain` 0x3cea030, called from the validator L1 vote tracker prune at 0x422dbb0. The `l1-shared` rows are reached
  from the block start and have no closer owner yet.

## Check

`python3 verify.py` compares the committed compiler output with #115. `--build` compiles twice first (rustc 1.95.0,
opt-level 3, overflow checks, 16 codegen units, thin LTO, chrono 0.4.38 from `src/node115-base/vendor`; `base` and `support` are copied from [RE-010](../RE-010-i3919-exchange-prune-retain-callees/)). Output with
the rejected corruptions: `offline.log`.

## Owner of drop_listed_rows (2026-12-18)

The eight drop_listed_rows bodies (VecDeque retain_mut 0x24c08f0 0x24c10a0 0x57f0a90 0x57f2020; BTreeMap ExtractIf::next
0x239c260 0x239c580 0x51506d0 0x51509f0) were first given to l1-shared for want of a closer owner. callers.log shows each
is called only from orderbook's Book user map filter and demotion bodies 0x2dcf030, 0x2dcf3d0, 0x4de1240 and 0x4de3340.
functions.py now gives them to orderbook; bodies.bin is unchanged and only the component in records.json changes.
The other l1-shared rows keep their owner for now: 0x3877d60 and 0x454f190 are called from 0x3ce8df0 (itself l1-shared,
reached from block start), 0x454f450 from foundation 0x3cea900, 0x24c0ee0 and 0x57f0120 from uncompared exchange leads
0x2dceaf0, 0x4de0910 and 0x4de2e00.

## Owner of drop_listed_ids (2026-12-19)

The note above said 0x3ce8df0 is reached from block start. callers.log (2026-12-19 section, made with owner_scan.py)
shows otherwise: the L1Map retain 0x3ce8df0 is called only from 0x2c509b0, 0x55bef10 and 0x55c0010, two calls each.
Those three callers are one shape. Their own panic Locations are l1/src/spot_meta.rs:119, :590 and :1055 and
l1/src/asset/pdi.rs:32 (assets in research/components.json), with one l1/src/books.rs:14 and one
l1/src/dex_registry/perp_dex.rs:29. They also load the externalPerpPxs error text. The retain_mut 0x454f190 and the
ExtractIf::next 0x3877d60 are called only from 0x3ce8df0. The predicate closure comes from that assets code, so
functions.py now gives all three to assets. bodies.bin is unchanged; only the component in records.json changes.
The callers are owner-table leads (inlined-location), not proved owners. Still l1-shared here, as leads with no
better owner: reset_amounts 0x24c0ee0/0x57f0120 (callers 0x2dceaf0, 0x4de0910, 0x4de2e00, no Locations, reached
from exchange leads), drop_default_entries 0x454f450 (caller foundation 0x3cea900, reached from action-wire
0x3ec0880) and expire_by_closure 0x24c1690 0x24c3a60 0x57f14a0 0x57f1690 (chains end in abci leads 0x5486720 and
0x54897e0).
