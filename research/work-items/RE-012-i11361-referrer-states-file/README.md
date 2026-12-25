# RE-012-i11361-referrer-states-file: the referrerStates file of fileSnapshot and compute-referrer-states, byte for byte

- Component ID: RE-012 `hl-node` APIs on synchronized state ([#11361](https://github.com/lalalune/hyperliquid-source/issues/11361)).
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: based on `origin/main` `ad73f172b9`. The request, the reply `null` and
  the file writers come from [the l4Snapshots files](../RE-012-i11361-l4-snapshot-replies/README.md).
- Claim status: observation for `observations.txt` and `vectors.json`; inference where labelled.
- Scope included: the file of `/info` `fileSnapshot` with `referrerStates` and of the command
  `compute-referrer-states`, as JSON and MessagePack; what a failure does.
- Scope excluded: the `referral` reply of `/info`, the other two stages of a referral state, every
  progress gate. No byte window is registered.

## Question

`hl-node` answered 500 to `fileSnapshot` with `referrerStates` and did not implement `compute-referrer-states`.
What does #115 write?

## Observations

`verify.py` interprets `0x273bd20` (`/info`) and `0x273bb10` (the command) whole on four modelled states,
122 functions in all. Both make the same bytes for the same state.

- **Owners.** The walk goes over the users of the state (`0x231e880`, `0x231ef30`) and keeps those that
  registered a referral code (`0x24e5a2f`). Every row is `[address, {"stage": "ready", "data": ...}]`, sorted by
  address (`0x2daff70`). There is no limit of 5,000 rows, as there is for one user on `/info`.
- **Data.** `code`, `nReferrals`, and `referralStates`, one row per linked user: the three amounts of
  token 0, `timeJoined`, `user`, and `tokenToState` with the three amounts of every token.
- **Amounts** (`0x2f0fee0`). `cumVlm` is the volume over 100. `cumRewardedFeesSinceReferred` (cell +0x20) and
  `cumFeesRewardedToReferrer` (cell +0x18) are over ten to the wei decimals of the token.
- **timeJoined** is in milliseconds, and 0 for a time before 1970 (`0x2f104c7`).
- **Order.** Largest `cumRewardedFeesSinceReferred` first, ties by address (`0x2eda1b0`).
- **Left out.** A linked user without a fee row is not in the list, nor in `nReferrals` (`0x2ee5f16`).
- **Failures.** A directory or file that cannot be written is a dropped error (`0x273be8c`); the reply is
  `null`. For `/dev/null` nothing is called. A fee cell of a token that is not listed is a bounds
  panic (`0x2f105e5`).

## Implementation and checks

- `src/hl-node/src/engine/referrer_states.rs` makes the file from the ledgers of the referral actions
  and the trades. `/info` and `compute-referrer-states` use it, with the writers of the `l4Snapshots` files.
- `files_equal_the_bytes_of_node115` stores the four states in a node, persists a checkpoint, restores it,
  and asks for the 16 files over loopback HTTP. The 8 files without a height are also made by the
  function of the command. All equal `vectors.json`.
- Older tests expected the refusal (`http_server.rs`, `tests/e2e_node_runtime.rs`); they now expect `null`.

```sh
p=research/work-items/RE-012-i11361-referrer-states-file
python3 -B $p/verify.py | diff -u $p/observations.txt -
CARGO_TARGET_DIR=work/target cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib referrer_states
bash $p/controls.sh
```

`verify.py` rejects four one-byte changes to the target and `controls.sh` rejects six source faults.
`offline.log` holds the results.

## Limitations

- Served, not interpreted: the allocator, `memcpy`, `memcmp`, `bcmp`, `0x15020f0`, `0x15024a0`, and the
  thread-local of the thread pool. The pool reports no threads, so the walk is not split.
- The modelled maps of links and cells are rings; the B-tree form of larger maps was not modelled.
- `hl-node` has no table of all users, so it lists every owner. That an owner is always a user
  of the state is an inference.
- `hl-node` answers 500 for a token that is not listed, where #115 panics. It prints a failed write, and
  its command ends with status 4 then; #115 was only seen to drop the error.
- The third word of a fee cell (+0x10) is not in the file and has no name yet.
- `hl-node` does not store a fee cell of zeros, so it cannot show one that #115 would keep.

Next question: which header, and so which hash, does #115 give an EVM block (`0x29a8d83`)?
