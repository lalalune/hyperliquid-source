# RE-004 #3908: spotSend's body 0x2bfd360 run from #115 bytes to its return

- Component ID: `assets` (issue #3908, remaining-work item "Follow one spot amount through #115":
  from the balance check to the stored balance rows)
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit: packet written on origin/main `a7f9608620` plus
  [RE-004-i3908-spot-send-body-checks](../RE-004-i3908-spot-send-body-checks/README.md)
- Claim status: observation (emulated #115 bytes) plus differential comparison with `hl-node`'s
  `spot_send::send`
- Scope included: `0x2bfd360` (FDE `0x2bfd360..0x2c0045a`) from `0x2bfdc01` (the sibling packet's
  stop) to its return, with every function reached on the way: fee payment `0x2bfc4e0`
  (FDE `..0x2bfcecd`), `0x2bfbe20` (`..0x2bfc4d2`), hold `0x3bf4b00` (`..0x3bf4c25`), debit
  `0x3bfa910`, the record accrual `0x2a8a8e0` (`..0x2a8aa69`), credit `0x2c01920`
  (`..0x2c02dc9`, with `0x3bfa910`, the holder note `0x3c003c0`, `0x2a8a8e0`, `0x2c01570`), the
  event `0x2bfced0` (`..0x2bfd0b7`) and the tail of `0x2c00460`. The balance rows of the sender
  and the receiver and their record value are read back from emulated memory afterwards.
- Excluded: the event's content and where it goes; the holder note and the other zero fields
  below (written, not compared); a fee actually paid (no quote token is set, so every fee is
  `0x105`); the EVM path past `+0x42ad`; prices (no token is in a spot pair); B-trees deeper than
  one leaf; byte identity and window registration. No gate change.

## Method

[emulate.py](emulate.py) reuses the sibling packet's machine (`tools/x86_115.py`; Python serves
only libc, the jemalloc `malloc`/`sdallocx` and the scaler `0x421e9d0`) and lets `0x2bfd360` run
on instead of stopping at `0x2bfdc01`; the request, fee and path byte are still read from the
body's frame there. Additions, all in this packet:

- `realloc` (GOT `0x64df588` -> `0x635a7a0`, reached from RawVec grow `0x43bd550`) is served as
  `malloc` from the same arena plus a copy of the new size.
- The IndexMaps keyed by address (`+0x3f0` spot users, `+0x968` records) always get a hashbrown
  table (8 buckets; capacity, growth_left and items set): past the balance check #115 probes
  them with one entry too (`0x26fe6d0` from `0x2a8a8e0`) and inserts into them.
- A balance B-tree's length (user entry `+0x18`) and the root leaf's parent pointer (`+0`) are
  set; the sibling left filler there because nothing before `0x2bfdc01` reads them (its rows do
  not depend on them).
- Each token row's spot-pair list (`+0x58`/`+0x60`) is empty, so `0x3bf61d0` finds no price.
- States can hold balances in the second form #115 uses (below).

Exchange fields first read after the balance check are zero in every state and must be listed
(`FIELDS_ZERO` in emulate.py, with the reading instruction); a read outside every listed field
halts the run. The zero fields: `+0x0` (4), `+0x50`, `+0x60`, `+0x68`, `+0x78` (event inputs),
`+0x98`/`+0xa0` (spot pairs), `+0x378..+0x398` (`quote_token_to_status`, RE-010-i11358-spot-send-fee),
`+0x5d0..+0x5e8`, `+0x610..+0x628` (holder note map), `+0x660`, `+0xb9a`, `+0x4138..+0x4150`
(path of the token-row-0 address), `+0x42ad`.

Corpus ([states.tsv](states.tsv), [cases.tsv](cases.tsv)): the sibling's 1,654 cases plus four
states (`ntl`: third balance values 3,000 / 1,000 / 9 / 5; `deque`, `ntl_deque`,
`three_users_deque`: the same balances in the deque form), 1,822 cases. The 527 that pass the
balance check are written; the others end in the sibling's tags.

## Observations (emulated #115 bytes)

1. A user's spot balances are `enum { VecDeque<(u64, (total, hold, entry_ntl))>, BTreeMap }`
   with the `i64::MIN` niche at entry `+0`. The deque is `cap, buf, head, len` with 32-byte rows
   sorted by token. `0x3ccabb0` (from `0x3bf4b00` and `0x3bfa910`) rewrites a B-tree under 32 rows
   (`cmp rax, 0x20` at `0x3ccabdf`) into the deque through `0x3dbe740`, freeing the tree. Tree and
   deque states give identical rows (`test_deque_and_tree_forms_agree`).
2. With no fee: `0x3bf4b00` adds the amount to the sender's hold, `0x3bfa910` (debit, `ecx = 1`
   at `0x2bfe5ef`) takes it from total and hold, `0x2c01920` credits the receiver. Rows are made
   when missing, also for an amount of 0 (sender and receiver). The third value is unchanged on
   both sides when no price exists (500 ABC with 1,000 leaves `0:0:1000`; the receiver's
   `7:0:5` becomes `507:0:5`).
3. `0x2a8a8e0(exchange, user, delta, flag, other)` gets the USD value of the units negated for
   the sender (`0x2bfe649`) and positive for the receiver; it adds `delta / 10,000` (truncating,
   `sar 11` on the `0x346dc5d63886594b` product) to record `+0x10`, and to `+0x18` it adds `other / 10,000` when the flag is set, else
   `delta / 10,000`; both saturate with an alert. 1 USDC (1e8 units here) gives -100 / +100; tokens without
   a price give 0. A receiver without a record gets one.
4. A fee (`0x2bfad60` not 0) with `quote_token_to_status` empty: `0x2bfc4e0` answers `0x105` and no
   row, record or user entry changes (374 rows).
5. To the token's system address (path 1): `0x15f` at `0x2bfe3dd` while `+0x42ad` is 0 (29 rows).
6. Sender equal to token row 0's address (`+0x12c`): `0x2db05e0` finds nothing in the empty map
   at `+0x4138` and the body answers `0x17a` (8 rows, `0x2bfddd9`).
7. Sender equal to the token's system address (path 2): `0x1a2`; with a fee of 1,000,000 the fee
   is not paid and the receiver gets no account (1 row).

Outcome mix (summary.json): 116 `0x1a2` (one with a fee, item 7), 374 `0x105`, 29 `0x15f`, 8 `0x17a`.

## Comparison with hl-node

`spot_send_settles_as_0x2bfd360` in `src/hl-node/src/spot_send.rs` runs `send` on each row of a
state hl-node stores (users with all three balance values, records marks, vaults, native token)
and compares the sender's and receiver's rows of the token as `total:hold:entry_ntl`, `-` or
`absent`. 351 of 527 rows are compared and agree: 69 settled sends, 1 settled send by a system
sender, 261 `0x105` rows where #115 changes nothing and hl-node refuses the block ("the fee for a
new account is not implemented", it does not store `quote_token_to_status`), 19 EVM rows hl-node
refuses, and 1 path-2 row with a fee (#115 `0x1a2` with no receiver account; hl-node refuses).
176 rows are in states with fields hl-node does not store and are counted. hl-node does not keep
the record values of item 3.

The counts above are from before [RE-004-i3908-spot-token-actions-block](../RE-004-i3908-spot-token-actions-block/README.md). hl-node has since stored freeze sets, outcome tokens and the switch,
and 441 rows are compared.

Mutation controls on hl-node (offline.log): dropping `hold += amount`, skipping the receiver
for an amount of 0, clearing `entry_ntl` on a debit, and crediting twice for 500 units each fail.

## Controls

`emulate.py --self-test` patches 5 target bytes; each changes `cases.tsv`: `0x2bfc4fb` (`je` ->
`jne`, the no-fee exit of `0x2bfc4e0`), `0x2bfc5c9` (its `0x1a2` tag), `0x3bf4be4` (the hold
store's displacement), `0x2bfe5f0` (debit flag 1 -> 0), `0x2a8a9bc` (accrual shift 11 -> 10).

## Reproduce

```sh
P=research/work-items/RE-004-i3908-spot-send-settle
python3 $P/verify.py
python3 -m unittest tests.test_assets_spot_send_settle_115 -v
CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked \
  --manifest-path src/hl-node/Cargo.toml --lib spot_send
(cd $P && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) holds the outputs. Python 3.12.3, rustc 1.95.0.

## Limits and next step

The zero fields are not named and their non-zero behaviour is not run; the event content, the
holder note and `0x2c01570`'s effects are written but not read back. Prices (a token in a spot
pair, so `entry_ntl` and the record values move), a paid fee (`quote_token_to_status` with a
token of status 0: kind 1 from the spot balance, kind 2 through `0x2a82ea0`), and B-trees of 32
rows or more are next. hl-node keeps no record value (`+0x968 +0x10/+0x18`) for spotSend.
