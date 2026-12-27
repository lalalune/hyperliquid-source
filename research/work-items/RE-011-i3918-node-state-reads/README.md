# RE-011-i3918-node-state-reads: what the read precompiles find in the state of the node

- Component ID: `evm` and `hl-node` ([#3918](https://github.com/lalalune/hyperliquid-source/issues/3918), also
  [#11361](https://github.com/lalalune/hyperliquid-source/issues/11361)).
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Source commit / reference commit: based on `origin/main` `33e378f808`. No external code is used.
- Claim status: observation for `observations.txt` and `vectors.txt`; inference where labelled.
- Scope included: the replies of `0x0804` (stakes of a user) and `0x0810` (whether the L1 knows a user), and the same in
  `hl-node` for `eth_call` and `eth_estimateGas`.
- Scope excluded: the other read precompiles, and every progress gate. No byte window is registered.

## Question

Which state do the two reads need, and when can `hl-node` answer them from its own?

## Method

`reads.py` writes small states into the memory of the repository's interpreter and runs the callbacks of the dispatch table at
`0x646e4e0` on them. The machine and the read context are those of
[RE-012-i11361-simulation-reads](../RE-012-i11361-simulation-reads/README.md). Nothing is executed natively. `vectors.txt` has the
states as text and 74 calls with the replies of #115. The unit test in `hl-node` builds its ledgers from the same text.

## Observations

- `0x0804` (`0x38e1760`, rows by `0x3d6ff90`): the offset 0x20, a count, then validator, wei and lock time for each stake, in the order
  of the validators. The time is in whole milliseconds since 1970, and 0 before. A user without a stake gets an empty array for
  4,168 gas. No token is looked at. Both forms of the map give the same rows.
- `0x0810` (`0x38e3cf0`): 1 if the table of users (node state +0x14d8) has a row for the address, else 0. Nothing in the row is read.
- A new sub-account gets a row: `0x285d01d..0x285d0c2` of `createSubAccount` (`0x285c7e0`) adds one unless there is one.
- Gas is 1,000 and 33 for each byte of input and output. It is asked for the input before the state is read, and again with the output.

## Implementation

`src/hl-node/src/engine/read_precompiles.rs` answers both. `NodeEngine::has_user_row` decides about `0x0810` with the rule that
`userRole` already had ([RE-012-i11361-user-table-role](../RE-012-i11361-user-table-role/README.md)): a recorded row, the mark of an unpaid
account or a sub-account that this node created give 1. The answer is 0 only if every row since the first block was recorded and
nothing in the ledgers names the address. Otherwise the request ends with -32000, as before.

A node that started from a #115 state file has no balances, stakes or prices in its ledgers. Until now it answered `0x0801`,
`0x0803` and `0x0805` from the empty ones. Now only `0x0809`, and `0x0810` for a user of the file, get an answer there.

## Reproduce

Python 3 with capstone 5.0.7, the pinned binary in `artifacts/node/115/hl-node`, Rust 1.95.0, from the repository root:

```sh
p=research/work-items/RE-011-i3918-node-state-reads
python3 -B $p/verify.py | diff -u $p/observations.txt -      # less than a minute, one core
CARGO_TARGET_DIR=work/target cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib node_state_reads
CARGO_TARGET_DIR=work/target cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test evm_simulation_context --test activation_fee
(cd $p && sha256sum -c MANIFEST.sha256)
```

`verify.py` changes one byte of the target in eight places. `offline.log` has the results.

## Limitations

- `hl-node` does not say whether a vault, an agent, a staker, a validator or an account of the EVM without a recorded row has one.
  It does not know what their creation did to the table, so `0x0810` ends with -32000 for them.
- An answer 1 is wrong if #115 removes rows. No removal is known, but none was ruled out.
- `hl-node` does not keep the set of disabled precompiles, so it never refuses one for that reason.
- The states are small and made up.
