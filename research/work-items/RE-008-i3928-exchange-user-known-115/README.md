# RE-008 / #3928 · Exchange user lookup over clearinghouse and spot user maps

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Found in the staking part list (address proximity); the code belongs to `exchange`, so the windows are registered there.

## Result

Three complete #115 FDEs of 423 B each are reproduced from source: 407 of 423 bytes raw-equal in each window.
The other 16 bytes are four call fields. In both windows each field names the same #115 callee
(`offline.log`, `records.json` `calls`):

| Window | Layout | Raw-equal | Call fields |
| --- | --- | ---: | --- |
| `0x2c6eb00..0x2c6eca7` | `Exchange<A>` with the clearinghouse `Vec` at +0x7c0 | 407 / 423 | hash 0x4717440 (x2), find 0x3ee6740, find 0x3ee69c0 |
| `0x55ff610..0x55ff7b7` | `Exchange<A>` with the clearinghouse `Vec` at +0x1330 (0xb70 later) | 407 / 423 | same four callees |
| `0x55ff7c0..0x55ff967` | second copy of the +0x7c0 layout body | 407 / 423 | same four callees |

`0x55ff7c0` is a second instance of the 0x2c6eb00 body (same bytes, same four callees); the same compiled body
matches it, and it was added on 2026-12-22 (callers: 0x2d44d5e -> 0x2c6eb00, 0x5935373 -> 0x55ff610, 0x5935603 -> 0x55ff7c0).

## Observations (from #115 bytes)

* The loop walks a `Vec` of 0x510-byte records (pointer +0x7c8 or +0x1338, length +0x7d0 or +0x1340). Each record holds an
  `IndexMap` at +0x60 (entries pointer +0x68, length +0x70, table +0x78, `RandomState` keys +0x98/+0xa0).
  Then one more `IndexMap` at +0x3f0 of the same state is tested. Bucket keys sit at +0x80 and +0x58.
* `IndexMap::get_index_of` is inlined (empty and one-entry fast paths); the hasher (0x4717440) and
  `RawTable::find` (0x3ee6740, 0x3ee69c0) stay out of line.
* The 20-byte key is copied to the stack once per map before the length tests. The hasher gets the caller pointer;
  the equality tests and the `find` closure get the copy.
* The shared hasher 0x4717440 calls `DefaultHasher::write` once with 20 bytes and writes no length prefix
  (`verify.py --check` asserts this). That is the fixed-hash `Hash` of `H160`, not `[u8; 20]`.
* The same 0xb70 shift appears in the dex-registry windows `Exchange(+0x7c8)` and `Exchange(+0x1338)`
  (RE-001-i3920-hip3-check-and-subdeployers).

## Source (harness/, MIT)

`Exchange::<A>::user_known(&self, user: &H160) -> bool` is true when any clearinghouse `has_user(*user)` holds,
else it returns `spot_has_user(*user)`. Both helpers take the address by value and call `IndexMap::contains_key`.
`A` is padding that models the two #115 layouts. Field names are descriptive guesses; only the offsets are observed.
The value types are opaque arrays of the observed size.

Build: rustc/cargo 1.95.0, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `codegen-units = 2`,
indexmap 2.7.1, hashbrown 0.15.2 and primitive-types 0.12.2 from the repository vendor trees.
`harness/src/comp.rs` adds `get` and `swap_remove` users of both maps. They are a build device: with a single user,
`find` and the hasher are inlined into `get_index_of`, which then is not inlined here.

## Controls (offline.log)

* Every unmasked one-bit flip of all three bodies is rejected; the target digest and FDE bounds are checked.
* `codegen-units = 16` gives 456-byte bodies (the hasher sits in another unit, so the key copy is not forwarded to it).
* Passing the borrowed key straight to `contains_key` gives 383-byte bodies (no per-map copy).
* Neither variant reproduces a #115 window.

## Not claimed

The callers (0x2d44d5e, 0x5935373, 0x5935603) and the meaning of the result are not traced. The names of the two maps
(perp clearinghouse users, spot users) are inferred from the layout and the dex-registry packet, not proven.
No callee body, unwind record or component gate is claimed.

## Reproduce

```sh
p=research/work-items/RE-008-i3928-exchange-user-known-115
python3 $p/verify.py --build "$TMPDIR/uk" --check "$TMPDIR/uk"
python3 $p/verify.py --variants "$TMPDIR/ukv"
python3 tools/run_tests.py --only tests/test_exchange_user_known_115.py
```
