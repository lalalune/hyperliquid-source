# RE-012 #11358: start hl-node from a #115 state file, execute signed blocks, stop and go on

- Component ID: offline node (`src/hl-node/src/state_start.rs`), issue #11358.
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: observation for the anchors that [`verify.py`](verify.py) checks;
  inference and limits where marked.
- Scope: which fields of the 58 Exchange and 16 Locus fields hl-node takes from a
  complete `.rmp` state file, which of them its blocks advance, and whether a stop
  between blocks changes the result. Excluded: every other field, and a comparison
  with a state or a block of the real chain.

Static only: the target is read; it was not executed. No network, no private key:
the signatures in the tests are fixed bytes that recover to some address.

## Observed in the target

1. The begin step `0x5483850`, called at `0x5a04fe9` before the actions, moves the
   time (`+0x60`) to the previous time (`+0x6c`) and takes that of the block only if
   it is later (`0x548388c..0x54838d0`). It always adds one to the height (`+0x28`)
   and stores the round (`+0x30`).
2. The admission `0x54848e0` adds one to the attempts (`+0xb40`, `ctr.tn`) before it
   looks at the nonce set of the key (`+0x3af0`), and to the admitted actions
   (`+0xb48`, `ctr.vn`) only if the nonce is good. Then it adds the weight to `R`
   (`+8`) of the `ust` row of the account and stores the time of the block in `t`
   (`+0x30`, `0x5484ecf..0x5484ef3`), in a new row if there is none.
3. `evmUserModify` (`0x2c1d590`) gives `0x92` if `evm_enabled` (`+0x42ad`) is off.
   Otherwise it writes the choice to `+0x1c` of the row of the account in
   `user_to_evm_state` (`+0x3ff8`), and makes the row also for the choice `false`.

The other three actions are those of earlier packets:
[account settings](../RE-011-i3929-account-settings/README.md),
[multi-sig accounts](../RE-010-i11358-multi-sig-users/README.md).

## What hl-node does with each field

`verify.py` compares this table with the source.

| State and index | Field | Use | By |
|---|---|---|---|
| exchange 3 | `agent_tracker` | Advanced | nonces, signer lookup, `approveAgent`, begin of a bucket |
| exchange 6 | `sub_account_tracker` | Read | checks of `approveAgent` and `convertToMultiSigUser` |
| exchange 13 | `scheduled_freeze_height` | Read | stop at that height |
| exchange 19 | `user_to_display_name` | Advanced | `setDisplayName` |
| exchange 21 | `user_to_scheduled_cancel` | Read | only to refuse a block at which one is due |
| exchange 33 | `begin_block_logic_guard` | Advanced | begin of a bucket |
| exchange 34 | `user_to_evm_state` | Advanced | `evmUserModify` |
| exchange 35 | `multi_sig_tracker` | Advanced | `convertToMultiSigUser`, admission |
| exchange 38 | `evm_enabled` | Read | `evmUserModify` |
| locus 0 | `ctx` | Advanced | time, previous time, height, round; hardfork is read |
| locus 1 | `cls` | Read | only which accounts exist |
| locus 2 | `scl` | Read | only which accounts exist |
| locus 4 | `ust` | Advanced | `R` and `t` of a row |
| locus 5 | `chn` | Read | chain |
| locus 9 | `qus` | Read | restricted accounts |
| locus 10 | `ctr` | Advanced | attempts and admitted actions |
| locus 12 | `vlt` | Read | only which addresses are vaults |

The other 49 + 8 fields are decoded, kept and written back as they were: among them
all orders (`perp_dexs`, `spot_books`), staking (`staking`, `c_staking`), `bridge2`,
`hyper_evm`, and the votes. The state root of hl-node covers them through the digest
of the file it started from.

Because of that, a block after such a start may hold only `noop`, `evmUserModify`,
`setDisplayName`, `approveAgent` without a name and `convertToMultiSigUser`. The node
refuses the whole block, and its state stays as it was, for any other action, for
opaque bytes, for a time that is not later than that of the state, and when a
scheduled cancel is due. It also refuses to serve `/info` and EVM requests then.

## Checks

[`offline.log`](offline.log) has the outputs. `src/hl-node/tests/state_file_start.rs`
uses a synthetic state: `populated.rmp` of
[RE-009-node115-abci-named-checkpoint](../RE-009-node115-abci-named-checkpoint/README.md),
in the spelling of the #115 writer and with every field filled, at hardfork 1 and
with accounts for the signers.

- Started and written out at once, the file is the same byte for byte.
- Four blocks with five signed actions, the last one signed by an agent that the third
  block approved. A node that stops after each block has, after each, the state root,
  the written file, and the #115 root of that file (59 of 59 inputs, empty EVM) of a
  node that never stops.
- Only `agent_tracker`, `user_to_display_name`, `user_to_evm_state`, `ctx`, `ust` and
  `ctr` differ after the blocks (and the guard, if a bucket began).
- The result of an action follows the file: a used nonce `0xcd`, a restricted account
  `0x120`, a name in use `0xe4`, a multi-sig account `0x124`, no EVM `0x92`.
- Refused with no change: the blocks above, a shortened or longer file, a file with
  two maps that disagree, another chain, another file for the same directory, a
  directory with a state of its own, a changed copy of the file.
- As processes: two `hl-node run-non-validator --abci-state` over loopback. The
  follower gets the blocks from the other, is killed, resumes, is shut down, resumes,
  and `translate-abci-state` then writes the file of a run without a stop.
  `check-reachability` gives its root.

19 of 19 single changes to the source make a test of that file fail
(list in `offline.log`).

## Inferences

- Of these five actions only the listed fields change. This rests on the earlier
  packets for each action, not on a new search for stores.
- A new `ust` row starts at zero with the time of 1970, as in
  RE-012-i11361-action-usage-charge.

## Unknown, and not done

- No state file and no block of the real chain is here, so the written file is not
  shown to be that of #115 after the same blocks.
- #115 does more at the begin of each block and at the start of a period (funding,
  staking, guards, pruning). Those fields stay as they were, so the file and its root
  are not claimed to be those of #115.
- In which order #115 stores new rows. New rows go after the old ones, by address.
- The last value of `tx_index` in a file that #115 writes. It is kept.
- Times within a block finer than a millisecond are refused.
- The container was not run with such a file.

## Next question

Take the open orders of `perp_dexs` and `spot_books` from the file, so that `cancel`
and a due scheduled cancel can run.
