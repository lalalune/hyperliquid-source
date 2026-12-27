# RE-012 #11358: cancel the open orders of a #115 state file

- Component ID: offline node (`src/hl-node/src/state_start/orders.rs`), issue #11358.
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: observation for the steps in [`steps.tsv`](steps.tsv) on the synthetic
  state [`orders.rmp`](orders.rmp); inference and limits where marked.
- Scope: `cancel`, `cancelByCloid` and the scheduled cancel of an account on the books of
  the first perpetual DEX and the spot books, and the check at admission of an account
  without a row in `ust`. Excluded: placing and matching orders, other DEXes, outcomes,
  trailing stops, orders with a priority, and the rest of the begin and end steps.

`tools/x86_115.py` interprets the target. The node was not executed. No network and no
private key: accounts are fixed bytes, and the signer record is given to the admission.

## Method

[`orders115.py`](orders115.py) builds the state with the target's reader `0x422e674` and
restore `0x3c2e860` ([`live.py`](live.py)). The target's admission `0x54848e0` then places
24 orders of three accounts, and the writer `0x5480950` writes the file. The script edits
that file as trades and prices would: two orders partly filled, distinct prices, another
position, one leverage-3 market, one frozen account. This is `orders.rmp`. The target reads
it and writes it back unchanged.

Each step then sets what the begin step `0x5483850` stores before its first call (time,
previous time, height, round), runs one action through the admission or `0x2bf9910` for an
account, and writes the state file. `steps.tsv` has the time, the account, the action, the
result and the SHA-256 of the file. An account `D+P@E` stands for an action that the key P
signed for D, in a bundle of the broadcaster E; without `@` the bundle is from an address
that is no broadcaster. `old` is a `noop` with a nonce five days back.

## Observed

1. A request with an asset that does not exist is refused as a whole, before any cancel:
   `0x64` for a perpetual asset, `0x195` for a spot asset, by the first such row. Then
   comes the check for a frozen token, `0x16e`. The weight and the nonce are still used.
2. A row gives `0x1a2`, or `0xc9` for an order that is not there or belongs to another
   account. `ctr.tc` grows by the rows, `ctr.sc` by the rows with `0x1a2`. Children that go
   with their parent count in neither.
3. Children go first. Then the order leaves its peer and its parent.
4. Index maps lose an entry by moving the last one into its place. The freed slot
   becomes the next free one and holds the number of the one before.
   Field `z` of the level is cleared. The list `r` of the account is not changed.
5. `ust.no` falls by one for each order that goes, and `uaR` of the account gets the asset.
6. A resting perpetual order gives its *original* size back to the open order tracker,
   whatever was filled. The row takes the present mark price (the second of the three
   prices), position and leverage. Without a position the leverage is that of the first
   margin tier, at most 20. `e` changes by the difference of the margins. Rows of zeros go.
7. A resting spot order gives back the hold of its *remaining* size, and `scl.pmr` of the
   account gets the token.
8. `0x2bf9910` takes the perpetual books in order and then the spot books, and in each the
   orders of the account by ID, stored trigger orders among them. It then removes the
   account from the book, which an ordinary cancel does not. `ctr` stays.
9. An account without a row in `ust` is refused with `0x36` (`0x5484961..0x5484b65`), before
   the attempt is counted, except in two cases. The fifth argument of the admission is in
   `c_staking.broadcasters` (`0x5484a83`); its only caller passes the broadcaster of the
   bundle, `+0x20` of the bundle (`0x58674cb`, `0x586773a`). Or the *account* is the signer
   of a validator profile (`0x3c3d240`). The key does not count: a key of the account that is
   itself a broadcaster or a signer is refused, and so is an account that is only in
   `allowed_validators`.
10. New rows of `ust` and of the nonce sets follow the old ones in the order in which they
    were made. An action with a nonce that is too old makes the nonce set of its key, but no
    row of `ust`.

## What hl-node does

`orders.rs` keeps the orders in the form of the file and does the above. After each of the
39 actions, and after both scheduled cancels, hl-node writes the file that #115 wrote, byte
for byte, with these fields set by the test:

- `current_round` of `c_staking.stakes` and `jailed_signers`, which the begin step sets and
  hl-node leaves as it was;
- after a scheduled cancel, also `user_to_scheduled_cancel`, the bucket guards and
  `agent_tracker`: hl-node ran its begin step, and the target only `0x2bf9910`.

A scheduled cancel falls due when the time of the block, to the nanosecond, reaches it, and
runs only at the begin of a period (the guard of `begin_block_logic_guard`; from the reading
of the code). hl-node had refused every block from that time on.

A data directory that an older hl-node started from a state file has no orders in its
ledger. It is refused with a message, and the file has to be started in a fresh directory.

Item 9 also corrects the start from a state file: it let in every account of `cls` or `scl`.
hl-node takes the broadcaster of the verified client bundle that holds the action. A block in
its own batch format names no broadcaster, so there only signers are excepted.

A block is refused, and the state stays, for an action with a `vaultAddress`, a cancel inside
a `multiSig` (not compared), a row with an asset from 100,000 on, a level or order with a priority, a trailing stop, and a scheduled
cancel of an account with orders on another DEX.

Fields of the state file: 14 advanced, 7 read, 53 kept (before: 8, 9, 57). The table, with three
more since [RE-012-i11358-state-file-clocks](../RE-012-i11358-state-file-clocks/README.md), is in
[RE-012-i11358-state-file-start](../RE-012-i11358-state-file-start/README.md).

## Checks

```sh
python3 -B research/work-items/RE-012-i11358-state-file-cancels/verify.py   # about 2 minutes
cd src/hl-node
cargo test --offline --lib -- state_orders
cargo test --offline --test state_file_start
```

`verify.py` makes `orders.rmp` and `steps.tsv` again and compares them. Five changes of one
byte of the target each change the result or the file. [`offline.log`](offline.log) has the
outputs, and the single changes to the Rust source with the tests that see them.
`state_file_start` runs signed cancels and a scheduled cancel that falls due, with and without
a stop after each block, and compares roots and files.

## Unknown, and not done

- No state file or block of the real chain is here. The state is synthetic.
- The begin and end steps were not interpreted as a whole: they stop at calls of the host
  (`open64` of `/proc/self/cgroup`, `sysconf`). hl-node does not do their other work.
- That the due accounts are taken in the order of their addresses, their count grows and the
  time is cleared comes from the reading of the caller (`0x2be2411`), not from these steps.
- The steps before the admission of a bundle are not done: the gate `0x3c3cfc0`, which
  refuses all actions of a bundle from an address that may not send it, and the check of the
  broadcaster's nonce `0x560dca0`, which counts attempts too.
- `approveAgent` and `convertToMultiSigUser` were not compared with a file of the target here.
  RE-012-i11358-state-file-clocks has one file of each.

## Next question

Which state do `order` and `scheduleCancel` need beyond the fields that are now loaded?
