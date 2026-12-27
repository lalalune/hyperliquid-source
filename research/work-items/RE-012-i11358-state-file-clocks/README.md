# RE-012 #11358, RE-010 #3919: the post-only period and field `s` of `ust` after a start from a state file

- Component ID: offline node (`src/hl-node/src/state_start.rs`, `block_actions.rs`), issues #11358 and #3919.
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: observation for the rows of [`blocks.tsv`](blocks.tsv) and [`class.tsv`](class.tsv) on the
  synthetic state [`clocks.rmp`](clocks.rmp). Findings marked "read" come from the disassembly only.
- Scope: `last_hlp_cancel_time`, `post_only_until_time`, `post_only_until_height`, and field `s` of the rows of
  `ust`, for the actions that hl-node runs on such a state. Excluded: the other steps of the begin step.

`tools/x86_115.py` interprets the target. The node was not executed. No network and no private key.

## Method

[`clocks115.py`](clocks115.py) changes `orders.rmp` of
[RE-012-i11358-state-file-cancels](../RE-012-i11358-state-file-cancels/README.md): a begin period of one second,
accounts without `s`, the account S with `s`, the HLP addresses H (list `0x421a3c0`), J and K (list `0x421a520`), a system address T, long periods for
the other steps, no scheduled cancel, and no key to be removed. The target reads this file and writes it unchanged.

One block of `blocks.tsv` is four runs of the target on one live state:

1. The caller of the begin step, `0x5483850`, up to its call of the begin step `0x54b66b0` at `0x5483a78`, or to
   `0x5483e0e` if there is no such call. This moves time, height, round and `begin_block_logic_guard`.
2. If the call was reached, `0x54ba946..0x54bac46` of the begin step, which sets the end of the period.
3. The bundles, with the gate and the admission, as in
   [RE-009-i3923-bundle-admission](../RE-009-i3923-bundle-admission/README.md).
4. The writer `0x5480950`. The row has the SHA-256 of its file.

So the whole file is compared, but the target did not run the other steps of the begin step in it. hl-node does not
do them either, apart from the agents and scheduled cancels, for which this state has nothing to do.

The begin step stops at calls that need threads of the host. For each block a second run therefore goes from
`0x5483850` through the begin step to `0x54bac46` on a copy of the state. It leaves out the 22 instructions in `SKIPPED`
(parallel loops, their timers, and uses of what these would have given) and the step at `0x54b9781`, as if that were not
due. Only this is compared from that run: whether a period of the guard began, and the three words. They are the same
as after steps 1 and 2 in all 16 blocks. No value of a table is set by hand.

## Observed: the period

1. The begin step runs only if the guard moves (`0x54839eb..0x5483a5b`). So the period is set only in the first block
   of each period of `begin_block_logic_guard`. A block 30 seconds and 1 nanosecond after the last cancel sets nothing
   if another block was in that second before it. This is the condition `new_bucket` of hl-node.
2. Exactly 30 seconds are not a pause, one nanosecond more is.
3. The time of the last cancel is kept by `0x5568930` (`cancel`, stores at `0x55689fe` and `0x5568a09`) and `0x556f420`
   (`cancelByCloid`). It is the clock with its nanoseconds. A list without rows or whose orders are not there counts.
4. A request that is refused before leaves the time: a bundle with `0xc6`, an old nonce, an asset that does not exist
   (`0x64`), a frozen token (`0x16e`), the two refusals below, and more than 10,000 rows. For these the dispatcher gives
   `0x158` in `0x5531120` (at `0x55314cd`) before it looks at an asset, so the check in `0x5568930` is not reached.

## Observed: field `s`

`0x5551540` runs after the check of the number of rows, the lookup of the assets and the check of frozen tokens.
It gives each market a class: `s` (0) or `v` (1).

| Market of a cancel | Class |
| --- | --- |
| of the first DEX without a deployer record, or with one without the list `ss` | `v` |
| of the first DEX with a list, for an account in it | `s` |
| the same, for an account that is not in it or has no value there | refused, `0x19d` |
| a spot pair | none |

- No class: nothing changes, also for a list without rows.
- An account without `s` gets the class. An account with the same class goes on. Another class is refused with `0x1a0`.
  So an account with `s` = `s` cannot cancel on the first DEX of a normal state.
- The zero address (read) and system addresses keep a row without `s`.
- A spot pair whose base token is in `utd` or `tto` of `outr` (a token of an outcome) is no spot asset: the lookup gives
  `0x195`. The quote token is not looked at.
- `noop`, `setDisplayName`, `evmUserModify`, `approveAgent` and `convertToMultiSigUser` do not change the field. The
  first three ask `0x5551540` without markets. The scheduled cancel `0x2bf9910` changes neither the field nor the time of the last cancel.

## What hl-node does

- The three fields come from the state file, change as above, are stored with the ledgers and go back into the file.
- The classes, the closed pairs and the list are in a new section at the end of the ledgers. Older ledgers decode as before.
- A directory that an older hl-node started from a state file has none of this, and its cancels may have changed the
  values. `open_from_state_file`, blocks and `write_state` refuse it with a message. The file has to be started in a fresh
  directory.
- Cancels on a started state ask in the order of #115: number of rows, asset, frozen token, class.

Before, the three fields stayed as they were in the file, `s` was never set, an account with `s` = `s` could cancel on the
first DEX, and a pair with a token of an outcome was a spot asset.

## Checks

```sh
python3 -B research/work-items/RE-012-i11358-state-file-clocks/verify.py   # about 10 minutes
cd src/hl-node
cargo test --offline --lib -- state_clocks
```

`verify.py` makes both tables again and compares them. Nine changes of one byte of the target each change a table.
[`offline.log`](offline.log) has the output, and the single changes to the Rust source with the tests that see them.
The test takes the ledgers through their stored form after each block, as in a restart.

## Unknown, and not done

- No state file and no block of the real chain is here. The state is synthetic.
- The begin step was not interpreted as a whole (see above). That the instructions that were left out do not touch the
  three words is read: `RE-010-i3919-post-only-period` lists all that use them.
- Actions inside a `multiSig` were not compared with a file of the target.
- Cancels on other DEXes and outcomes are refused as before. Only there one request can have markets of both classes
  (`0x19f`).
- On a state without a file hl-node keeps no classes.
- Nothing on a started state asks for the period: orders and `withdraw3` are refused there.
- No gate changes and no byte window.
