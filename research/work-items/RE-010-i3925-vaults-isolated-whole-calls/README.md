# RE-010 #3925: vaults with isolated positions in three markets

- Component ID: `vaults` (handlers in `src/action-dispatch`, blocks in `src/hl-node`)
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Reference commit: `fa4015cdea`
- Claim status: observation (interpreted target code). No gate requested.

What does a withdrawal do with an isolated position, whose margin is not in the
vault's balance, and with positions and orders in several markets? `hl-node`
refused a vault with an isolated position.

Included: three markets of the main DEX, cross and isolated positions, limit
orders, `updateLeverage`, `updateIsolatedMargin` and the vault actions. Excluded:
linked and trigger orders, funding payments, child vaults and borrow-lend.

## Reproduce

From the repository root, Linux x86-64, Python 3.12.3, Rust 1.95.0, offline:

```sh
e=research/work-items/RE-010-i3925-vaults-isolated-whole-calls
python3 -B "$e/verify.py"           # 2 minutes: vectors and records
python3 -B "$e/verify.py" --sweep   # 15 minutes on 4 cores: also the branch controls
python3 -B -m unittest tests.test_vault_isolated_115
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib vault
(cd "$e" && sha256sum -c MANIFEST.sha256)
```

`hl-node` is read, never run.

## Evidence

`markets.py` extends the exchange of `RE-010-i3925-vaults-trading-whole-calls` with
two markets and the router arms `0x25bfd90` (`updateLeverage`) and `0x25c0200`
(`updateIsolatedMargin`). 49 sequences make 1,893 operations and 15,388,677
interpreted instructions. The sum of cash and isolated balances is constant and
the positions in each market add up to zero after each operation. ELF VAs:

* **Value.** `0x44a9430` adds size times mark price for every position, and for an
  isolated one also its balance at `+0x10`. A cross position has stale bytes there.
* **Free margin.** The balance of an isolated position does not pay a withdrawal.
  If the rest does not cover it, `0x2c3f5e0` cancels orders (`0x23cdb30`, reason 7)
  and closes the same share of every position, isolated or cross.
* **Order of work.** Closes go by ascending market. If one side of a book is empty,
  that market is skipped and the others close (`three_one_side`). Orders of equal
  value are cancelled by market, then by ID, until the shortfall is covered
  (`three_ties`).

79 close orders and 13 cancellations by a withdrawal are in the vectors, as
`close` (size, limit, side, time in force) and `cancel` (ID, reason).

## Comparison

`src/hl-node/src/user_vaults/trading_tests.rs` sends the operations through the
entry points of a block and compares replies, cash, positions with their mode,
leverage and balance, reserved margin, resting orders, vaults and shares by bits.
All 49 sequences agree.

`src/hl-node/src/engine/vault_blocks_tests.rs` sends 157 operations of seven of
these and the trading packet's sequences as blocks of one signed action each,
`lifecycle` among them (all four vault actions, two depositors, a position in each
market). After each block the node writes a checkpoint, restarts from it with the
same state root, and must have the target's lines. The signatures are fixed bytes.
Before each block the test makes the key recovered from them an agent of the acting
account, so this does not test who may sign. Mark prices are set between blocks.

Controls:

* Rust: one changed digit of any of nine kinds of line fails exactly one sequence.
  Without the isolated balance in a vault's value 42 sequences fail. With the values
  taken before the closes instead of after each one, 23 fail.
* Target: `--sweep` inverts each of the 218 conditional jumps that the directed
  sequences execute in seven functions. 170 are noticed: 92 by a changed line, 3 by
  the conservation check, 75 stop the replay. 48 are listed as `unchanged_at` and are
  not explained one by one. 43 of them are also unnoticed in the trading packet.
  `0x2c40927` and `0x2c4103b`, open there, are noticed here.

## Results and limitations

`hl-node` now runs these withdrawals. It still refuses a vault with linked orders.
This compares behaviour and is no evidence of matching bytes, so the `identity`
gate stays open. Next question: what does a withdrawal do with trigger orders of
the vault, and with funding that is due?
