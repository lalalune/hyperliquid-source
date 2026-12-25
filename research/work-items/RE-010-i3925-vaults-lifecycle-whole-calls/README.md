# RE-010 #3925: vault lifecycles as whole calls

- Component ID: `vaults` (handlers in `src/action-dispatch`)
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Reference commit: `b5628763c8`
- Claim status: observation (interpreted target code). No gate requested.

Do the Rust handlers and the target's handlers leave the same state after each
step of a vault's life, when both start from accounts that hold only USDC? Does
the target conserve USDC on the way? Issue 3925 asks for this sequence test.
Earlier packets replayed single functions with supplied inputs.

Included: `createVault`, `vaultTransfer` in both directions, `vaultDistribute`
and `vaultModify`, on a `Normal` vault without positions or orders, as a ring
and as a B-tree of depositors. Excluded: positions, resting orders, child
vaults, borrow-lend, and the EVM and core-writer routes to the same functions.

## Reproduce

From the repository root, Linux x86-64, Python 3.12.3, Rust 1.95.0, offline:

```sh
e=research/work-items/RE-010-i3925-vaults-lifecycle-whole-calls
python3 -B "$e/verify.py"           # 1 minute: vectors and records
python3 -B "$e/verify.py" --sweep   # 15 minutes on 4 cores: also the branch controls
python3 -B -m unittest tests.test_vault_lifecycle_115
cargo +1.95.0 test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test vault_lifecycle_115
(cd "$e" && sha256sum -c MANIFEST.sha256)
```

`hl-node` is read, never run.

## Evidence

`lifecycle.py` calls the router's arms in the interpreter `tools/x86_115.py`, on
the exchange that `RE-006-node115-whole-match-call/replay.py` lays out.
Addresses are ELF VAs.

| Arm | Entry | Handler |
|---|---|---|
| 7 createVault | `0x283b2e0` | `0x2c3d6a0` |
| 44 vaultTransfer | `0x283c6b0` | `0x2c3f5e0` → `0x44ae810`, `0x44ab4a0`, `0x44af2f0` |
| 42 vaultDistribute | `0x283cf80` | `0x2bddac0` → `0x44a97b0` |
| 43 vaultModify | `0x2bde430` | itself |

54 sequences make 2,083 operations and 7,929,121 interpreted instructions in
215 functions (`records.json` lists them with a digest of their bodies). Memory
persists within a sequence, so each vault, address, share and counter was
written by the target. The fixture supplies the balances, fee routes, price,
mode, clock and an empty book. `gain` changes the vault's cash from outside, in
place of trading profit. The interpreter stubs memcpy, memmove, memset, memcmp,
getrandom (fixed seeds), malloc, free, realloc and the overflow diagnostic
`0x4524e40`, which was never reached.

Observations:

* **Conservation.** The sum of all cash changes only by `gain`, after each of the
  2,083 operations: 633 applied, the rest refused, `gain` or a clock change.
* **Refusals.** 33 pairs of action and tag occur (`replies` in the records). None changes a word of
  the exchange record, a balance, a vault, a share or a counter. A refused
  `vaultTransfer` still sets the clock at `+0x42a0`, except within the 300 ms
  limit (tag `0x1f`).
* **Rounding.** A final distribution leaves what rounding down the shares leaves: 1
  to 3 units of 10^-6 USD with few depositors, 34 with 67 (`many`). Nothing
  sweeps it. The closed vault then refuses transfers and distributions with tag 8.
* **No equity.** At zero equity a deposit gets tag 2 and below zero tag 9. A
  distribution of everything gets `0x12` at zero and `0x14` below. Withdrawals
  get `0xa` in both cases.
* **Commission.** 10% of a withdrawal's profit goes to the leader.

Layouts read by the printer: vault rows in the map at `+0xa18` have stride `0xd0`
with the vault at `+0x18`; depositors at vault `+0x50` have stride `0x48` in the
ring, and B-tree nodes hold keys at `+0x218`, the count at `+0x2f6` and edges at
`+0x2f8`; user totals are rows of `0x60` in the index map at `+0x968`.

## Comparison

`src/action-dispatch/tests/vault_lifecycle_115.rs` gives the same operations to
the Rust handlers and compares every printed line: reply, cash, vault record,
share weights by bits, basis, net, both times, user totals, aggregate, fee total
and the transfer clock. All 54 sequences agree, with no change to the model.
Sequences with more than eight depositors compare a hash of those rows. The
lines of one operation are compared without their order.

Controls:

* Rust: changing one digit of any of eight kinds of line fails exactly one
  sequence.
* Target: `--sweep` inverts each of the 312 conditional jumps that thirteen
  sequences execute in nine functions. 236 are noticed: 152 by a changed line, 5
  by the conservation check, 2 by the refusal check, and 77 stop the replay. The
  76 others are listed as `unchanged_at`. Those read are frees of empty vectors,
  bounds of float conversions, diagnostic levels, shortcuts for one row, and
  paths that need orders or positions (`0x2c408ba`, `0x2c40d1b`, `0x44abdfc`).

Two gaps of the shared decoder are filled in `lifecycle.py`, not in
`tools/x86_115.py`: `movhpd` stores and register forms, and `cmpsd`/`cmppd` with
all eight predicates.

## Results and limitations

This compares behaviour. It is no evidence of matching bytes for `0x44ad9e0`,
`0x44af2f0` or `0x44a97b0`, which remain uncompared in the `identity` gate.
`src/hl-node` refuses a block that moves money of a vault with positions or
orders. Next question: which close order and balances does arm 44 leave when a
vault with a position and resting orders cannot pay a withdrawal from free
margin?
