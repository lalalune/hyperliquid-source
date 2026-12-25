# RE-011-i3918-usdc-check: how #115 compares the USDC of both sides after an EVM block

- Component ID: `evm` ([#3918](https://github.com/lalalune/hyperliquid-source/issues/3918)).
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Source commit / reference commit: based on `origin/main` `fe3578370f`. No external code is used.
- Claim status: observation for `cases.tsv` (interpreted target bytes); inference where labelled.
- Scope included: `0x2c71250` from its entry to `0x2c71506`, with all that it calls there: the comparison `0x2c70160`, the calls
  into the EVM (`0x29a9e60`, `0x29aa110`, `0x29a1290`, `0x29620e0`), the delayed sends `0x3bee3a0` and the move to `put` `0x2317810`.
- Scope excluded: the builder `0x29a6b90`, what `0x2c71250` does later with sends and CoreWriter actions, and the vote that
  pays `put` out. No byte window is registered and no progress gate changes.

## Question

Which balances does #115 compare after an EVM block, when does that stop USDC, and what happens to the sends of the block?

## Method

`emulate.py` runs the target's bytes, with the EVM interpreter of the target itself, on made-up contracts for the wallet and the token.
Python serves the block builder, which returns the sends of the case, and the log. Nothing is executed natively. `cases.tsv` holds 665
cases: 359 pass, 228 are short, 75 fail before the sum and 3 have no contract.

## Observations

- Token 0 without `evm_contract` gives no result. `evm_extra_wei_decimals` other than -2 fails.
- The contract of token 0 ("wallet") answers `token()`: at least 32 bytes, the first 12 zero. Testnet and Mainnet accept one wallet
  and one token each, which are constants in the code. Local and Sandbox accept any.
- `balanceOf(wallet)` must equal the storage slot `keccak(pad32(wallet) || 9)` of the token. If `ta2` (`+0x398`) has a row for token 0, the balance of
  its `tea` counts too, without a look at its slot.
- The sum: the total of token 0 of its system address on the L1, plus 100 times both balances.
- It takes off `initial_usdc_evm_system_balance` (`+0x4268`); then `put` (`+0x3780`), the sends of this block and the delayed ones, as one
  saturating 64-bit sum; then 100 times the queued rows of `l1_to_evm_erc20_queue` whose contract is the wallet.
- A delayed send is a row of `action_delayer` with tag `0xbf`, token 0 and the system address as its user. Amounts from `0x0ccccccccccccccc` do not count.
- A rest of 0 or more passes, and `ub` (`+0x37b8`) keeps the highest one. Any failure, or a result below 0, sets `ul` (`+0x37da`) and
  logs it once. Nothing here clears `ul`.
- While `ul` is set, also after a comparison that passes, the sends of token 0 leave the list and add to `put` by receiver. Other sends stay in order.
- The calls run as the zero address on chain 1 in block 0 at time 1. Code that writes is accepted.

Static reading, not run: the vote arm at `0x28d45f3` compares again with no sends while `ul` is not set, and after a pass pays all of `put` from the
system address through `0x2bfd360`. `0x28d466e` sets or clears `ul`, and `0x28d455b` sets `ub` to 0.

## Implementation

`evm::usdc_holdings` makes the calls. `usdc_check.rs` in `src/hl-node` has the comparison and its effects, and `L1ToEvm` stores `ub`, `put` and the
aligned tokens. `NodeEngine` runs it after each block that the end of an L1 block builds. Before, it refused these. The unit test replays all
665 cases. A test in `tests/class_transfer.rs` goes through signed blocks and a restart, to a pass and to a stop.

## Reproduce

Python 3 with capstone 5.0.7, the pinned binary in `artifacts/node/115/hl-node`, Rust 1.95.0:

```sh
p=research/work-items/RE-011-i3918-usdc-check
python3 -B $p/verify.py                                     # about 3 minutes
CARGO_TARGET_DIR=work/target cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib usdc_check
CARGO_TARGET_DIR=work/target cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test class_transfer
(cd $p && sha256sum -c MANIFEST.sha256)
```

`verify.py` derives the table again and changes one byte of the target in twelve places. Each must change the case that it names.

## Limitations

- The contracts are made up. The code of the real wallet and token was not available and is not claimed to pass.
- `hl-node` has no `action_delayer`, so it takes off no delayed sends. The unit test adds them up by the rule above.
- `hl-node` refuses a block whose EVM block sends other tokens, or USDC that is not stopped, to the L1, or makes CoreWriter actions. Its pools are
  empty, so none does yet.
- No state file fills `L1ToEvm` yet, and the vote that pays `put` out is not reconstructed.
- `chain` is taken as 0 Local, 1 Sandbox, 2 Testnet, 3 Mainnet, the order of `ChainName`.

Related: [cadence of the EVM blocks](../RE-011-i3918-evm-block-cadence/README.md), [queues to the EVM](../RE-011-i3918-l1-to-evm-queues/README.md),
`RE-011-node115-evm-query-pair` (byte equality of `0x29a9e60` and `0x29aa110`), `RE-010-node115-exchange-transitions` (the latch, with given results).

Next question: which effects do the remaining sends and CoreWriter actions of a block have in the second half of `0x2c71250`?
