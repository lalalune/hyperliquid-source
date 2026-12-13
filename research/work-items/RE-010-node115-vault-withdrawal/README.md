# RE-010 · Arm 44 after withdrawal admission

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3`. MIT. Static offline
analysis following RE-010-node115-vault-dispatch. Scope covers
action-dispatch/src/{vault,vault/settlement,vault/withdrawal}.rs and
tests/handler_admission/vault.rs, plus the real node115-mid-market-plan
dependency and three offline lock updates. No dependency version changed.

## Target observations

* 0x2c407bf calls 0x44ab4a0 through 0x64e7bc0. On success it supplies
  kind, displayed ratio, amount taken and original ratio at +8, +0x10,
  +0x18 and +0x20 respectively. These are distinct. 0x2c40887 probes
  the requested address at 0x446bdd0. Only a positive shortfall enters
  order collection. 0x2c40953 visits each 0x120-byte book in DEX 0,
  then 0x233c1b0 projects 40-byte records using order +0xb0, book
  +0x110, order +0xe0, +0xf0 and +0xd2, in that order. The names
  price, asset, size, order ID and side follow from the product,
  position-size comparison, cancellation lookup and fill paths.
* 0x2c41484 sorts lengths 2 through 20 via 0x26c9440 and longer
  lists via 0x64e7be0 to 0x4f3a500 and 0x4f9e290. At 0x26c9561
  and 0x26c95c3 the position lookup is 0x446bcd0. Orders reducing a
  position without crossing zero come last. Within each group, failed
  products (overflow or greater than 0x7ffffffffffffffe) precede valid
  ones, then smaller products come first. The comparison preserves
  ties. 0x2c40c44 passes reason 7 to 0x23cdb30. Exactly result byte 2
  rechecks the reserve at 0x447e7c0. Compare the original reserve less
  the new one, saturating at zero, with the original shortfall.
  Equality stops the loop. 0x2419810 follows even an empty scan.
* Kind 1 at 0x2c40d0f calls 0x4478670 with the **displayed** ratio.
  The endpoints 0 and 1 skip position closing. Signed size from +24
  of each 72-byte position is scaled and truncated toward zero. Zero
  is omitted. Positive gives side 1 and negative gives side 0.
  0x2c40dcb snapshots the oracle rows before submission. The unsigned
  product at 0x2c40ed8 uses the magnitude and +0x20 of the 96-byte
  row selected by asset modulo 10,000. Below 10,000,000 it skips the
  candidate. An overflow goes to the builder. See also
  RE-001-node115-quantity-source.
* At 0x2c40f74 the 0x23e3b40 narrow builder reads the live best pair
  and rejects a missing side. The floor midpoint uses the AND plus
  halved XOR. The multipliers are 1.03 and 0.97, with 0x63efe40
  rounding and 0x2891f50 tick selection. A sell adds a tick even on
  an exact multiple. The insert at 0x23e3ec7 has kind 6 and source 1.
  This validates using the independent node115-mid-market-plan Rust
  implementation. See RE-014-mid-market-order-builder-115.
* 0x2c4107f reselects the vault. 0x2c41138 passes the **original**
  ratio and amount taken to 0x44af2f0. The two 0x446bdd0 calls
  read the stored vault address. There is no intervening DEX write.
  The debit at 0x44afbba precedes reweighting at 0x44afcdd and the
  second depositor lookup. The leader receives positive commission
  before the depositor receives the nonnegative remainder. The signed
  net slot at +0x10 loses the signed remainder. See
  vaults-split-body-115 and RE-007-node115-vault-distribute-and-map.
* The empty sentinel 0x8000000000000019 skips the event and returns
  success. On settlement 0x44b00bd writes the signed keep to +0xb0.
  0x2c41168 reads that field. After 0x44812b0 conversion the requested
  vault loses both counter changes and the depositor gains the secondary
  change. Recomputing on the full request would ignore commission and
  the partial payout when liquidity remains low.

## Replay and boundaries

Python 3.14 with Capstone 5.0.7 checks the digest, 46 complete FDE
decodes, 2,588 selected instructions with individual mutation controls,
one switch entry, 17 slots and 16 constants. Rust 1.95.0 tests use
synthetic states, including lock expiry, reserve changes,
tied orders, notional overflow, a missing bid, post-insert changes to
the oracle and position tables, commission and partial settlement.

```sh
e=research/work-items/RE-010-node115-vault-withdrawal
python3 -B "$e/verify.py"
(cd "$e" && sha256sum -c MANIFEST.sha256)
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test handler_admission vault::withdrawal
cargo clippy --offline --locked --manifest-path src/action-dispatch/Cargo.toml --all-targets -- -D warnings
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml
cargo test --offline --locked --release --manifest-path src/action-dispatch/Cargo.toml
for c in node115-mid-market-plan node115-modify-window-admission vaults l1-shared action-wire exchange; do
  cargo test --offline --locked --manifest-path src/$c/Cargo.toml
done
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test e2e_node_runtime -- --test-threads=1
```

Five focused cases, strict Clippy, 176 dispatch tests per profile and
the other suites (5, 4, 12, 8, 66, 77 and 10) passed. Logs substitute
`<repo>` for the checkout. before-exchange.log retains an intermediate
concurrent GlobalSettings change. The retry passed with that field
present. No captured program ran.

Liquid withdrawals settle directly. When the market loop is required,
finish_vault_withdrawal resumes with the same exchange and an implementation
of WithdrawalBook. The host supplies ordered book rows, quotes, decimals,
actual cancellation, insertion, dependent fills and their ledger effects.
The test book is a controlled substitute. The model assumes valid, stable
table keys and a single resume without unrelated mutations. Account
preparation and restoration, underlying matching, panic paths, diagnostics,
event buffer lifetimes and raw identity remain outside this comparison.
No milestone change.
