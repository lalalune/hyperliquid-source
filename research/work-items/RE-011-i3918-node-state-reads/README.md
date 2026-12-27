# RE-011-i3918-node-state-reads: what the read precompiles find in the state of the node

- Component ID: `evm` and `hl-node` ([#3918](https://github.com/lalalune/hyperliquid-source/issues/3918), also
  [#11361](https://github.com/lalalune/hyperliquid-source/issues/11361)).
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Source commit / reference commit: based on `origin/main` `33e378f808`. No external code is used.
- Claim status: observation for `observations.txt` and `vectors.txt`; inference where labelled.
- Scope included: the replies of `0x0800`, `0x0804`, `0x0806`, `0x0807`, `0x080a`, `0x080f`, `0x0810` and `0x0813`, and the same
  in `hl-node` for `eth_call` and `eth_estimateGas`.
- Scope excluded: the reads that `hl-node` does not answer (below), and every progress gate. No byte window is registered.

## Question

Which state do these reads need, and when can `hl-node` answer them from its own?

## Method

`reads.py` writes small states into the memory of the repository's interpreter and runs the callbacks of the dispatch table at
`0x646e4e0` on them. The machine and the read context are those of
[RE-012-i11361-simulation-reads](../RE-012-i11361-simulation-reads/README.md). Nothing is executed natively. `vectors.txt` has the
states as text and 866 calls with the replies of #115. The unit test in `hl-node` builds its ledgers from the same text.

## Observations

**Stakes and users**

- `0x0804` (`0x38e1760`, rows by `0x3d6ff90`): the offset 0x20, a count, then validator, wei and lock time for each stake, in the order
  of the validators. The time is in whole milliseconds since 1970, and 0 before. A user without a stake gets an empty array for
  4,168 gas. No token is looked at. Both forms of the map give the same rows.
- `0x0810` (`0x38e3cf0`): 1 if the table of users (node state +0x14d8) has a row for the address, else 0. Nothing in the row is read.
- A new sub-account gets a row: `0x285d01d..0x285d0c2` of `createSubAccount` (`0x285c7e0`) adds one unless there is one.

**Perps.** An asset number is 10,000 times the DEX plus the place in it. The rows of the DEXes have 0x510 bytes. A number without a
DEX or an asset fails with `Asset N is out of range.`, in 0x080f a missing DEX with `Invalid perp DEX`.

- `0x0806` (`0x38e76f0`) and `0x0807` (`0x38e8e40`): the words at +0x20 (mark) and +0 (oracle) of the price row, for created DEXes too.
  A price of 0 is returned, not refused.
- `0x080a` (`0x38e5070`): a tuple of name, margin table, size decimals, largest leverage and a flag that is 1 for every margin mode but 0. The
  leverage is that of the first tier, or 3 without tiers. It has no cap of 20.
- `0x0800` (`0x38e1060`, asset of 16 bits) and `0x0813` (`0x38e41f0`, 32 bits): signed size, entry value, signed raw USD (0 for a cross
  position), leverage, isolated. A stored record counts also with size 0. Without one the leverage is that of `0x080a`, but at most 20,
  and the last word is the flag of the asset.
- `0x080f` (`0x38e2e10`): the four words of `0x3beb980` with isolated positions and the initial margin, which `marginSummary` of
  `clearinghouseState` has as well: signed value, margin, notional, signed raw USD. No account gives four zeros.

Gas is 1,000 and 33 for each byte of input and output. It is asked for the input before the state is read, and again with the output.

## Implementation

`src/hl-node/src/engine/read_precompiles.rs` answers twelve of the 21 reads: `0x0800`, `0x0801` (not for outcome assets), `0x0803` to `0x0807`,
`0x0809`, `0x080a`, `0x080f`, `0x0810` and `0x0813`. The first DEX is in the perp ledger, created ones are in the deployment ledger. Before,
`0x0806` and `0x0807` failed for every asset of a created DEX with the text for a missing one.

`NodeEngine::has_user_row` decides about `0x0810` with the rule that `userRole` already had
([RE-012-i11361-user-table-role](../RE-012-i11361-user-table-role/README.md)): a recorded row, the mark of an unpaid account or a sub-account
that this node created give 1. The answer is 0 only if every row since the first block was recorded and nothing in the ledgers names the
address. Otherwise there is no answer.

A node that started from a #115 state file has no balances, stakes or prices in its ledgers. It used to answer `0x0801`, `0x0803` and
`0x0805` from the empty ones. Now only `0x0809`, and `0x0810` for a user of the file, get an answer there.

## Reproduce

Python 3 with capstone 5.0.7, the pinned binary in `artifacts/node/115/hl-node`, Rust 1.95.0, from the repository root:

```sh
p=research/work-items/RE-011-i3918-node-state-reads
python3 -B $p/verify.py | diff -u $p/observations.txt -      # one to three minutes, one core
CARGO_TARGET_DIR=work/target cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib node_state_reads
CARGO_TARGET_DIR=work/target cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test evm_simulation_context --test activation_fee
(cd $p && sha256sum -c MANIFEST.sha256)
```

`verify.py` changes one byte of the target in 14 places. `offline.log` has the results.

## Limitations

- Not answered, so the request ends with -32000: `0x0802` (vault equity), `0x0808`, `0x080b`, `0x080c`, `0x080d` and `0x080e` (spot prices, pairs, token
  records and supply, best prices), `0x0811` and `0x0812` (lending), `0x0814` (not understood), and `0x0801` for outcome assets.
- Assumption of `hl-node`, not seen in #115: no market of the first DEX has a margin mode but the normal one. `PerpMarket` has no field for it, so
  the last word of `0x080a` and of a default position is 0 there.
- `hl-node` keeps no account on a created DEX, so positions there are the default and summaries are zero. Its block actions still reject an
  `updateLeverage` or an order for such an asset with the tag of a missing market (`0x64`), where the resolver of #115 (`0x46aac00`) finds the market. After such
  an action the state differs from that of #115, and so do these two reads.
- `hl-node` does not say whether a vault, an agent, a staker, a validator or an account of the EVM without a recorded row has one.
  It does not know what their creation did to the table, so `0x0810` has no answer for them.
- An answer 1 is wrong if #115 removes rows. No removal is known, but none was ruled out.
- `hl-node` does not keep the set of disabled precompiles. It takes none as disabled.
- `0x080f` was compared on 28 accounts with up to four positions. A value beyond 64 bits was not tried.
- A margin table that the DEX does not have stops `0x080a` and the default of `0x0813` with a panic. `hl-node` gives no answer.
- The states, contracts and tokens are small and made up.
