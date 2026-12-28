# RE-011-i3918-node-state-reads: what the read precompiles find in the state of the node

- Component ID: `evm` and `hl-node` ([#3918](https://github.com/lalalune/hyperliquid-source/issues/3918), also
  [#11361](https://github.com/lalalune/hyperliquid-source/issues/11361)).
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Source commit / reference commit: written on `origin/main` `33e378f808`, then merged with `7b14c9361d` and checked again there. The
  whole test run of `hl-node` was repeated after a merge with `d6aa309b71`. No external code is used.
- Claim status: observation for `observations.txt`, `vectors.txt`, `chains.txt` and `orders.txt`; inference where labelled.
- Scope included: the replies of `0x0800`, `0x0804`, `0x0806`, `0x0807`, `0x080a`, `0x080f`, `0x0810` and `0x0813`, and of `0x0803` at
  prices beyond 63 bits; the replies of `0x0800`, `0x0801`, `0x0803`, `0x080f` and `0x0813` after orders; the read context of the blocks
  of the EVM; the same in `hl-node` for `eth_call`, `eth_estimateGas` and the blocks that it builds.
- Scope excluded: the reads that `hl-node` does not answer (below), and every progress gate. No byte window is registered.

## Question

Which state do these reads need, when can `hl-node` answer them from its own, and what do contracts find that a block of the EVM
calls? `hl-node` built its blocks without any read precompile, so a contract that used one got an empty reply and no error.

## Method

`reads.py` writes small states into the memory of the repository's interpreter and runs the callbacks of the dispatch table at
`0x646e4e0` on them. The machine and the read context are those of
[RE-012-i11361-simulation-reads](../RE-012-i11361-simulation-reads/README.md). Nothing is executed natively. `vectors.txt` has the
states as text and 904 calls with the replies of #115, or `stop` where it panics. The unit test in `hl-node` builds its ledgers from
the same text.

In `reads.py` Python stands in for the allocator, for `memcpy`, `memset` and `memcmp`, for the question which features the processor has
(answer: none), and for the last step of a panic. The default accounts of perps (`0x64fda80`, made by `0x44e9f40`) and of spot
(`0x64fd958`, by `0x3d25c00`) are lazy statics, which the code of #115 makes at the first use. An earlier version of the harness wrote both
as already made; all replies are the same without that.

`blocks.py` fills the L1 state of the chains of
[RE-011-i3918-system-transactions](../RE-011-i3918-system-transactions/README.md), where the block builder `0x29a6b90` runs whole. The
contract of a token asks the precompiles while it receives a transfer, and stores the replies and the gas of each call.
`chains.txt` has six such chains with eight blocks.

`orders.py` takes the rigs of [RE-010-i3919-spot-orders-in-blocks](../RE-010-i3919-spot-orders-in-blocks/README.md) and
[RE-010-i3919-builder-fees-in-blocks](../RE-010-i3919-builder-fees-in-blocks/README.md), which run whole order actions one after
another on one exchange in memory. After each one the callbacks run on that same exchange, with the context of a block of the EVM.
`orders.txt` has 15 of their scenarios with 196 operations and each reply that an operation changed. The rigs leave the largest
leverage for a withdrawal (DEX +0x509) at 0, where `0x0803` would divide by it, so `orders.py` writes 10 there. Orders do not read it.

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
- Mark prices beyond 63 bits: `0x3beb980` takes the price of each record that counts, also of one with size 0, and panics for such a
  price (`0x448b810`), as it does if price times size leaves 64 bits (`0x448b821`). So `0x080f` stops for each record in such a market.
  `0x0803` (`0x38df640`) stops only for a cross one, and `0x0813` still answers. No real price comes near.

Gas is 1,000 and 33 for each byte of input and output. It is asked for the input before the state is read, and again with the output.

**Blocks.** `0x2c71250`, which the end of an L1 block calls for each block of the EVM, gives the builder the addresses of its own live
state (`0x2c712c0..0x2c71310`): the parameters of `eth_call`, in the layout of the exchange. So a contract sees the state after the actions
of the L1 block.

- A system transaction reaches the read precompiles, with CALL, STATICCALL and DELEGATECALL. `0x0809` gives the word at +0x28, whatever
  the number of the EVM block is.
- `0x0800`, `0x0801`, `0x0809` and `0x0814` are warm from the start: BALANCE costs 100 at the first use, as at the second. `0x0815` and `0x07ff`
  are accounts like others. The first use costs 2,600, and a call of `0x0815` succeeds with an empty reply.
- A read that fails, or has too little gas, takes all the gas of the call and returns nothing.

**After orders.** The reads find what an order has left at once, without a further step.

- A resting bid adds price times lots of the quote token to the hold that `0x0801` returns, a resting ask its lots of the base token. The
  total stays. A cancel or a fill takes the hold back. A fill moves the totals of both sides, less the fees, and the entry notional of
  the base token. So a contract that wants the free balance has to subtract the second word from the first.
- `0x0800` and `0x0813` give the size and entry value after each fill. The raw USD of an isolated position includes its fees, also that of a
  builder. A resting order changes neither, and no word of `0x080f`. Only `0x0803` goes down, by the margin that the order holds.
- A fee leaves the value and the raw USD of `0x080f` of the account that pays it. The replies for a builder do not change with its credit.

Static reading: the height at +0x28 is that of the L1 block being applied. The start of the block adds one to it
([`0x2bdf270`](../RE-010-node115-begin-block-identity/README.md)), the actions follow, then the end
([order](../RE-009-i3923-apply-block-pair-115/README.md)). The worker that calls the end `0x2c71eb0` prints `applied block` with that word
[right after it](../RE-009-node115-abci-applied-height/README.md).

## Implementation

`src/hl-node/src/engine/read_precompiles.rs` answers twelve of the 21 reads: `0x0800`, `0x0801` (not for outcome assets), `0x0803` to `0x0807`,
`0x0809`, `0x080a`, `0x080f`, `0x0810` and `0x0813`. The first DEX is in the perp ledger, created ones are in the deployment ledger. Before,
`0x0806` and `0x0807` failed for every asset of a created DEX with the text for a missing one.

`NodeEngine::build_due_evm_blocks` gives the builder the same reads, with the height of the L1 block that it ends. `latest_height()` still
is one less there. If a contract uses a read without an answer, also in a call that is undone, the node refuses the L1 block and puts everything
back. #115 never does that. It is the rule of `hl-node` for state that it lacks, and the alternative would be a wrong state.

The unit test `contracts_in_a_block_read_the_state_of_the_l1` applies an L1 block for each block of `chains.txt`. The hash, the system
transactions, the nonces and all 151 slots are those of #115, and so is the gas, which the contract stored. A test in
`tests/class_transfer.rs` does it with a signed `spotSend`, whose contract reads the balance that the transfer has left.

`0x0801` has no answer while the node has no tokens, as the perp reads have none without a market. A new data directory has neither. The
code of #115 would say `Invalid token` for an empty list, but its token 0 is USDC (`0x3c49700`), so we take it that the list is never
empty there. Before, `eth_call` gave that error too (-32003 instead of -32000), and a contract in a block found a failed call.

`check_marks` in `clearinghouse_state.rs` refuses the prices beyond 63 bits. Before, `0x0803` took such a price as 0, and `0x080f` and
`marginSummary` left out a record that is only a chosen leverage.

The builder has the state of the EVM while it runs. `build_evm_block_with` puts it back before it returns an error, so a caller of
`build_evm_block_from_pools` keeps its accounts.

The unit test `reads_find_what_orders_have_left` runs the operations of `orders.txt` in blocks of `hl-node`, with the code that `main` has for
spot orders and builder fees. After each one it asks for every user again: 3,288 replies are those of #115, so the holds, positions
and totals that these blocks leave are what the reads expect.

`NodeEngine::has_user_row` decides about `0x0810` with the rule that `userRole` already had
([RE-012-i11361-user-table-role](../RE-012-i11361-user-table-role/README.md)): a recorded row or the mark of an unpaid account give 1.
A new sub-account has a recorded row since [RE-010-i11358-sub-account-ust](../RE-010-i11358-sub-account-ust/README.md). One that this node
created before, whose ledger file has no such row, gives 1 as well. The answer is 0 only if every row since the first block was recorded and
`NodeEngine::is_mentioned` does not find the address. Otherwise there is no answer. It looks at

- the balances and the volumes of perps and spot, the days of spot volumes, leverages, positions and the margin of orders;
- the owners of resting orders, trigger orders and TWAPs;
- stake above 0, validators and their signers, vaults, agents, collected builder fees, accounts of the EVM and system addresses.

Orders and trades come with a recorded row if blocks of `hl-node` made them. But `books_mut`, `spot_trades_mut` and the like can give them to a
node without one. In #115 a resting order adds the row (`0x23f673a`, `0x23f6aea`, `0x23fcbd2`), and volumes (perp +0x50, spot +0x40), days
(spot +0x20) and positions are parts of an account.

A node that started from a #115 state file has no balances, stakes or prices in its ledgers. It knows which accounts there are, their orders,
the post-only period and their classes, but no amount. It used to answer `0x0801`, `0x0803` and `0x0805` from the empty ledgers. Now only
`0x0809`, and `0x0810` for a user of the file, get an answer there.

## Reproduce

Python 3 with capstone 5.0.7, the pinned binary in `artifacts/node/115/hl-node`, Rust 1.95.0, from the repository root:

```sh
p=research/work-items/RE-011-i3918-node-state-reads
python3 -B $p/verify.py | diff -u $p/observations.txt -      # one to four minutes, one core
CARGO_TARGET_DIR=work/target cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib -- node_state_reads refused_evm_block
CARGO_TARGET_DIR=work/target cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test evm_simulation_context --test activation_fee --test class_transfer
bash $p/controls.sh                                          # 42 builds of hl-node
(cd $p && sha256sum -c MANIFEST.sha256)
```

`verify.py` changes one byte of the target in 21 places, and `controls.sh` puts 42 faults into the Rust source, one at a time.
`offline.log` has the results.

## Limitations

- Not answered, so a request ends with -32000 and a block is refused: `0x0802` (vault equity), `0x0808`, `0x080b`, `0x080c`, `0x080d` and `0x080e` (spot
  prices, pairs, token records and supply, best prices), `0x0811` and `0x0812` (lending), `0x0814` (not understood), and `0x0801` for outcome
  assets.
- Assumption of `hl-node`, not seen in #115: no market of the first DEX has a margin mode but the normal one. `PerpMarket` has no field for it, so
  the last word of `0x080a` and of a default position is 0 there.
- `hl-node` keeps no account on a created DEX, so positions there are the default and summaries are zero. Its block actions still reject an
  `updateLeverage` for such an asset with the tag of a missing market (`0x64`), where the resolver of #115 (`0x46aac00`) finds the market.
  After such an action the state differs from that of #115, and so can these reads.
- `hl-node` does not say whether a vault, an agent, a staker, a validator or an account of the EVM without a recorded row has one.
  It does not know what their creation did to the table, so `0x0810` has no answer for them.
- `is_mentioned` does not look at the other tables that hold addresses, such as nonces, approvals, referrals, settings, the masters of
  sub-accounts, the leaders and depositors of vaults, or requests of the bridge. In a block an action fills them. Whoever is charged for it has
  a recorded row, and for the others #115 adds none. A user that only a caller of `hl-node` has put there gets 0.
- An answer 1 is wrong if #115 removes rows. No removal is known, but none was ruled out.
- `hl-node` does not keep the set of disabled precompiles. It takes none as disabled.
- `0x080f` was compared on 40 accounts with up to four positions, and after orders in one market.
- If the sum of values leaves 64 bits, #115 goes on with the largest one. `0x080f` of `hl-node` does so too (one account), but its `0x0803`
  gives no answer.
- `orders.txt` has limit orders on pairs against USDC and on one market of the first DEX. The spot orders that `hl-node` refuses, triggers,
  liquidations and funding are not in it. The rigs run the action functions, not signed blocks.
- A margin table that the DEX does not have stops `0x080a` and the default of `0x0813` with a panic. `hl-node` gives no answer.
- `hl-node` builds blocks only with a filled `L1ToEvm`, which neither a genesis nor a state file gives yet. Its pools are empty, so the only
  transactions are those of queued transfers.
- The order of the calls at the start and the end of an L1 block is static reading. The chains set the height themselves.
- The states, contracts and tokens are small and made up.

Next question: does `0x080e` (`0x38e0100`, best bid and ask) give for a perp asset of the first DEX what the book in `Ledgers::books` has
after the operations of `orders.txt`? Of the nine it is the one whose state every `hl-node` has. `0x0808` and `0x080b` come after it:
they need the list of spot pairs, which a node has only if it was given `SpotMarketInputs`.
