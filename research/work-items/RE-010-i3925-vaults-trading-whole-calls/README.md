# RE-010 #3925: vaults that trade, as whole calls

- Component ID: `vaults` (handlers in `src/action-dispatch`, blocks in `src/hl-node`)
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Reference commit: `6ff5c11327`
- Claim status: observation (interpreted target code). No gate requested.

Which orders does a withdrawal cancel, which close order does it send, and what
is left, when the vault has a cross position and resting orders? `hl-node`
refused such a block.

Included: one market of the main DEX, limit orders of the vault and of others,
`createVault`, `vaultTransfer`, `vaultDistribute` and `vaultModify`. Excluded:
isolated positions, linked and trigger orders, more than one market, funding
payments, child vaults and borrow-lend.

## Reproduce

From the repository root, Linux x86-64, Python 3.12.3, Rust 1.95.0, offline:

```sh
e=research/work-items/RE-010-i3925-vaults-trading-whole-calls
python3 -B "$e/verify.py"           # 1 minute: vectors and records
python3 -B "$e/verify.py" --sweep   # 12 minutes on 4 cores: also the branch controls
python3 -B -m unittest tests.test_vault_trading_115
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib trading_tests
(cd "$e" && sha256sum -c MANIFEST.sha256)
```

`hl-node` is read, never run.

## Evidence

`trading.py` extends the exchange of `RE-010-i3925-vaults-lifecycle-whole-calls`
with the order entry `0x58fc770` of `RE-006-node115-whole-match-call`. 44
sequences make 1,280 operations and 9,061,885 interpreted instructions in 458
functions. Memory persists within a sequence. The fixture supplies balances,
fees, mark prices, the leverage cap (`+0x509` of the DEX) and, in the sequence
`spot`, one spot account. The sum of all cash is constant and all positions add
up to zero after each operation. ELF VAs:

* **Cancellation.** If free margin does not cover the withdrawal, `0x2c3f5e0`
  cancels orders of the vault through `0x23cdb30` with reason 7. It takes orders
  of one price by ascending ID, also when the later one has the lower slot of the
  book (`reused_slot`).
* **Close.** `0x23e3b40` builds an ordinary immediate-or-cancel limit order, not
  reduce-only, 3% from the mid price, and gives it to the matching engine
  `0x23ebea0` directly. It hits other orders of the vault, which are cancelled
  with reason 9 (`own_quote`).
* **No market.** With one side of the book empty, `0x23e3be3` returns before the
  engine is called.
* **Refused close.** A close that crosses nothing or is worth less than 10 USD
  leaves the withdrawal's reply as it is, and uses no order ID. The entry
  `0x58fc770` does use one for a refused order, in a handler (`0x23eaa98`) that
  this path does not reach (`one_side`: the next order has ID 103).
* **Spot USDC.** `0x44a9430` adds token 0 of the vault's spot account, found in
  the index map at `+0x3f0` of the exchange, over 100 (`spot`).

47 close orders and 32 cancellations by a withdrawal are in the vectors, as
`close` (size, limit, side, time in force) and `cancel` (ID, reason).

## Comparison

`src/hl-node/src/user_vaults/trading_tests.rs` sends the same operations through
the entry points of a block and stores and reads the ledger after each. It
compares replies, cash, positions, reserved margin, resting orders with IDs,
vaults, entries by bits, the aggregate and the fee total. All 44 sequences agree.
`close` and `cancel` lines are compared only by their effects. The price band is
wide in the test, because the vectors enter behind that check.

Two differences were found this way and corrected in `user_vaults.rs`: the ID of
a refused close, and the spot USDC in a vault's value, which had been left out.

Controls:

* Rust: one changed digit of any of eight kinds of line fails exactly one
  sequence. Without the spot USDC only `spot` fails.
* Target: `--sweep` inverts each of the 215 conditional jumps that the directed
  sequences execute in six functions. 169 are noticed: 94 by a changed line, 3 by
  the conservation check, 72 stop the replay. 46 are listed as `unchanged_at` and
  are not explained one by one. `0x2c408ba`, `0x2c40d1b` and `0x44abdfc`, which the
  lifecycle packet left open for want of positions and orders, are noticed.

## Results and limitations

`hl-node` now runs these withdrawals. It still refuses a vault with an isolated
position or linked orders. This compares behaviour and is no evidence of matching
bytes, so the `identity` gate stays open. Next question: what does a withdrawal
do with an isolated position, whose margin is not in the vault's balance?
