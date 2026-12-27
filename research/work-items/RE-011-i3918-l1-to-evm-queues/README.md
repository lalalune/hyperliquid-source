# RE-011-i3918-l1-to-evm-queues: which rows a transfer to the EVM queues, and what the sender pays

- Component ID: `evm` ([#3918](https://github.com/lalalune/hyperliquid-source/issues/3918)).
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Source commit / reference commit: based on `origin/main` `04d5e89c19`. No external code is used.
- Claim status: observation for `states.tsv` and `cases.tsv` (interpreted target bytes); inference where labelled.
- Scope included: the path of `0x2bfd360` (FDE `..0x2c0045a`) for a transfer to the system address of its token, up to the two
  queues: the price of the gas (`0x42131e0`, `0x38c2000`), the fee of an unpaid sender (`0x2bfad60`), who pays and with what
  (`0x2bfc4e0`, `0x2bfbe20`), and `user_to_evm_to_l1_wei_remaining`.
- Scope excluded: the parsing of `sendAsset` and `sendToEvmWithData` (`0x2c36af0`) and of
  `DeployerSendToEvmForFrozenUser` (`0x2c58320`), which call this body; a charge that a perpetual DEX pays (kind 2,
  `0x2a82ea0`); the order book behind a price. No byte window is registered and no progress gate changes.

## Question

Which L1 actions fill `l1_to_evm_native_token_queue` and `l1_to_evm_erc20_queue`, under which conditions, and what does a row cost?

## Method

`emulate.py` extends the interpreter of [the fee packet](../RE-004-i3908-spot-send-fee-paid/README.md) with the state of this path and
calls the body with a request of its own. Everything between the request and the queues is the target's code. Python
serves libc, the allocator, the drop of the request's bytes, and the price of a spot pair (`0x3c11570`). Reads of the
exchange outside a list of known fields stop the run. Nothing is executed natively.

`states.tsv` holds 68 states and `cases.tsv` 1,334 requests: 600 drawn, the others written. 566 are accepted and 768 get a tag.

## Observations

All callers of the body reach the queues through it: `0x2c00460` (`spotSend`, `subAccountSpotTransfer`), `0x2c36af0`, `0x2c58320`,
`0x2c219d0`, and the calls at `0x283caf6` and `0x28d7368`. The checks come in this order.

| Check | Tag |
| --- | --- |
| token 0: `hyper_evm.ul` is set, or the balance of the system address would pass `initial_usdc_evm_system_balance` | `0x27` |
| hold and amount do not fit the balance | `0x106` |
| `evm_enabled` (`+0x42ad`) is not 1 | `0x15f` |
| the sender is a multi-sig user | `0x163` |
| token 0: more than 10^15 units | `0x29` |
| native token with `send_to_evm_data` | `0x15d` |
| native queue has 3,000 rows | `0x161` |
| other token without `evm_contract` | `0x15f` |
| amount times 10^`evm_extra_wei_decimals` passes 256 bits, or a negative exponent leaves a remainder | `0xbf` |
| no native token | `0x10a` |
| ERC-20 queue has 10 rows | `0x161` |
| the gas alone is above `0x0ccccccccccccccb` units (`0x38c2000`) | `0x162` |
| unpaid sender: HYPE has no price (`0x2c00078`) | `0x176` |
| unpaid sender: the dollar in HYPE passes 64 bits (`0x2bfffee`) | `0x154` |
| the gas, with the fee of an unpaid sender, is above 100 HYPE (`0x2bffd86`) | `0x162` |

- **Native row**: units times 10^10, and the sender. It costs nothing, and an unpaid sender stays unpaid.
- **ERC-20 row**: the scaled amount, the token, `send_to_evm_data`, the system address, the contract and the sender.
- **Gas**: `ceil(gas limit * price / 10^10)` units of HYPE. The gas limit is that of the data, else 200,000. The price is the base
  fee of the block after the last small one, at least 0.1 gwei, which is also the price without such a block.
- **Unpaid sender**: one dollar is added, converted at the price of HYPE (`0x176` without one), or at par if HYPE is a quote
  token. The mark is cleared.
- **Payer**: the payer of the request, else the sender. HYPE from the spot balance pays. If it does not suffice and the
  sent token is a quote token of status 0, that token pays the worth of the charge; else the tag is `0x105`.
- **Remaining amounts**: on every chain but Mainnet (byte 3) and only if token 0 has a contract, a transfer of token 0 to the EVM
  adds to the sender's amount (saturating). A transfer of token 0 from the contract, or from the system address to anyone
  but the contract, takes from the receiver's, and gets `0x17a` if there is no row or too little. A row of 0 stays.
- A refused request leaves balances, queues, fees and amounts as they were.

## Implementation

`src/hl-node/src/l1_to_evm.rs` is the model, and `spot_send.rs` calls it for `spotSend` and `subAccountSpotTransfer`. The state (`L1ToEvm`) is
stored with the ledgers. Without it, a transfer to the EVM refuses the block as before.
`NodeEngine::build_evm_block_from_pools` runs the queued rows and empties the queues.

The unit test replays all 1,334 requests; `hl-node` refuses the block for 7 of them (see the limitations). For the others it compares the result, the rows, all balances of the accounts involved, `cumLedger`,
the unpaid mark, `token_fees_collected` and the remaining amounts. `tests/class_transfer.rs` takes signed actions to the block that runs them, with a
restart in between.

## Reproduce

Python 3 with capstone 5.0.7, the pinned binary in `artifacts/node/115/hl-node`, Rust 1.95.0:

```sh
p=research/work-items/RE-011-i3918-l1-to-evm-queues
python3 -B $p/verify.py                                     # about 3 minutes, one core
CARGO_TARGET_DIR=work/target cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib l1_to_evm
CARGO_TARGET_DIR=work/target cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test class_transfer
(cd $p && sha256sum -c MANIFEST.sha256)
```

`verify.py` derives both tables again and changes one byte of the target in ten places; each change must alter a row.

## Correction

The first version tested the limit of 100 HYPE on the gas before it looked up a price, and answered `0x162` where #115 answers `0x176` or
`0x154`. No request of the corpus had an unpaid sender, more gas than that and no price. The last 40 rows cover this order.

## Limitations

- `hl-node` has no parser for `sendAsset`, `sendToEvmWithData` and `DeployerSendToEvmForFrozenUser`, so rows with data and other payers
  occur only in the unit test.
- `hl-node` refuses the block when a perpetual DEX might pay the charge, when the price of HYPE is needed but not known, and
  when the contract of USDC sends to a new account (`0x2bfaffb` makes that account for free and marks it unpaid).
- No reader of a #115 state file fills `L1ToEvm` yet; `NodeEngine::set_l1_to_evm` does.
- `ul` is set by the comparison of `0x2c70160` after an EVM block, which [RE-011-i3918-usdc-check](../RE-011-i3918-usdc-check/README.md) reconstructs.
- States, tokens and contracts are made up. Only HYPE is in a spot pair, and its price comes from Python.
- Maps are leaves, and the event of the transfer (`0x2bfced0`) is not compared.

Next question, answered in `RE-011-i3918-usdc-check`: which balances does `0x2c70160` compare before it sets `ul`?
