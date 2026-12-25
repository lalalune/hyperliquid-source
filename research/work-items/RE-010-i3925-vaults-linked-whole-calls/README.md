# RE-010 #3925: vaults with linked, reduce-only and trigger orders

- Component ID: `vaults` (handlers in `src/action-dispatch`, blocks in `src/hl-node`)
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Reference commit: `a62db8fae4`
- Claim status: observation (interpreted target code). No gate requested.

Which orders does a withdrawal cancel if orders of the vault have a parent, a peer or
children, are reduce-only, or are stored trigger orders? `hl-node` refused every vault
action on a vault with linked orders, and cancelled reduce-only orders that #115 leaves.

Included: three markets of the main DEX, the orders, links and vault actions.
Excluded: orders that a price activates, funding payments, child vaults, borrow-lend.

## Reproduce

From the repository root, Linux x86-64, Python 3.12.3, Rust 1.95.0, offline:

```sh
e=research/work-items/RE-010-i3925-vaults-linked-whole-calls
python3 -B "$e/verify.py"           # 2 minutes: vectors and records
python3 -B "$e/verify.py" --sweep   # 15 minutes on 4 cores: also the branch controls
python3 -B -m unittest tests.test_vault_linked_115
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib vault
(cd "$e" && sha256sum -c MANIFEST.sha256)
```

`hl-node` is read, never run.

## Evidence

`linked.py` extends the exchange of `RE-010-i3925-vaults-isolated-whole-calls`.
Orders enter through `0x58fc770`. The target's own `0x58e48e0` (peers) and `0x58edb20`
(children) write the links, as separate operations and not as a group of orders. 55
sequences make 3,268 operations and 16,904,833 interpreted instructions, with 133
cancellations and 46 close orders by a withdrawal. The sum of cash and isolated
balances stays constant and the positions in a market add up to zero. ELF VAs:

* **List.** `0x2c40953` asks `0x23e0a30` for the vault's orders in each book. Its
  `0x22bb2f0` skips an order whose byte `+0xc0` (reduce-only) is 1 at `0x22bb4d1`. So a
  withdrawal cancels no reduce-only order, also if the other orders do not cover the
  shortfall (`exits_kept`). The later close can still trim or remove it (`exits`).
* **Children.** `0x23cdb30` cancels the children of an order with it, at every depth and
  with the same reason 7 (`parent`, `chain`), reduce-only ones too (`bracket`). If the
  list has a child later, it is already gone. A child that comes first leaves its
  parent's list (`child`).
* **Peers.** The peer of an order cancelled this way stays, without the link (`peers`).
* **Trigger orders.** A stored one is not in the list and holds no margin (`stored`). As a
  child it goes with its parent (`stored_child`).
* **Close.** A close order that meets the vault's own linked order cancels it and its
  children with reason 9 (`own_parent`). If it fills somebody else's order, the peer of
  that one goes with reason 11 (`other_peer`).

## Comparison

`src/hl-node/src/user_vaults/trading_tests.rs` sends 54 of the sequences (3,244
operations) through the entry points of a block and compares replies, cash, positions,
reserved margin, resting orders with their links, open-order counts, vaults and shares
by bits. All agree. In the two other sequences named `stored*` the links are not
compared, because `hl-node` keeps trigger orders without links. For that reason a
withdrawal that would cancel the parent of one still refuses the block, before it
changes anything: that is `stored_child`, which has a test of its own.

`src/hl-node/src/engine/vault_blocks_tests.rs` sends four of the sequences (`parent`,
`bracket`, `exits_kept`, `random_20`) as blocks of one signed action each, with a
restart from the checkpoint after each. The links are made between blocks, because
`hl-node` accepts no groups of orders in a block.

Controls:

* Rust: with reduce-only orders in the list, 3 sequences fail. One changed digit in a
  line of any of four further kinds fails exactly one sequence.
* Target: `--sweep` inverts each of the 195 conditional jumps that the directed
  sequences execute in six functions. 155 are noticed: 100 by a changed line, 55 stop the
  replay. `0x22bb4d8`, the reduce-only branch, is one of the 100. 40 are listed as
  `unchanged_at` in `records.json` and are not explained one by one.

## Results and limitations

`hl-node` now runs vault actions on vaults with linked orders and leaves their
reduce-only orders alone. This compares behaviour and is no evidence of matching bytes,
so the `identity` gate stays open. Next question: the actions of sub-accounts that hold
positions, and funding that is due.
