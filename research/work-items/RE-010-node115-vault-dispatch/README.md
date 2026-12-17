# RE-010 · Vault requests and keyed account limits

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3`. MIT. Static analysis of
arms 7, 13, 42, 43, 44 and the shared limit path in arm 79.
Scope covers action-dispatch/src/{vault,vault/settlement,account_windows,
accounts,selection,outcome/user,lib}.rs, handler_admission and
outcome_handlers tests, the real node115-modify-window-admission dependency
and offline locks for action-dispatch, exchange and hl-node.

## Observations and interpretation

* At 0x2c3911e and the corresponding sites for creation and transfer,
  class 0 through 2 bypass preparation. Class 4 consults +0x7b8 alone
  and other classes consult +0x7b9. With the flag clear, 0x239e390
  selects an original-user row at +0x9b0. The default at 0x26f719e has
  date word 0xf6401a. Two calls through +0x64e5130 to 0x420bdc0
  update consecutive windows using the clock at +0x60 and the periods
  and maxima from +0x728 through +0x740. Both changes survive rejection
  0x186. Either pass increments +0x30 and global +0xaa8 with saturation.
  0x2a88af0 is the subsequent account preparation boundary.
* Arm 13 reaches 0x273f660. The inputs are two ordered trees. It
  visits the second tree first, reading a count at +0x30 and u32
  assets. 0x46aac00 resolves markets. Spot fails with 0x174, named
  DEX perps with 0x65 and the normalized index. The first tree has
  count +0x18 and 20-byte child keys. Each count is capped at 10,000.
  At 0x2bde720 the caller must be a registered mode-2 parent and all
  children must belong to it. DEX 0 is required. 0x447ae0c handles
  zero or one child before netting. The detached representation checks
  ascending order and keeps the two traversals distinct.
* Arm 43 passes 22 bytes to 0x2bde430. Bytes +8 and +9 encode two
  optional booleans with 2 for no edit. The key starts at +10. The
  +0xa18 index can use a tree or ring. A missing key fails with 7.
  A caller different from +0xa0 fails with 0x11. A stale +0x8c
  returns success without edits. Otherwise +0xb5 and +0xb6 take
  the supplied values, including for closed rows.
* Arm 42 checks the word at +8 in 0x283cf80. 0x2bddac0 checks the
  +16 key, closed byte and leader in that order. A nonzero amount
  requires sufficient quantity at 0x446bdd0 before the minimum check.
  Zero requests closure. 0x44a97b0 requires at least 10,000,000 for
  explicit distributions. 0x44ac610 computes the reserve from 100
  divided by leader weight with six-place decimal rounding (mode 2
  at 0x421e9d0). Available funds cap the result. Closure requires
  available funds equal to equity and positive equity. The debit at
  0x44a9c51 precedes recomputing equity and setting +0xb4. 0x44aa43c
  and 0x44aa4c7 pay followers and commission. 0x44aa840 compares
  summed changes with the distribution. A deficit credits the stored
  vault address. A surplus debits a sufficiently funded leader. The
  coalesced changes at 0x2bde10e feed 0x2a8a8e0 with primary change
  for the requested key and secondary changes for all keys.
* Arm 7 passes the original caller to 0x283b2e0 and 0x2bdd3b0.
  DEX 0 is required. The optional fee starts at +8, name and
  description headers at +0x18 and +0x30, initial USD and nonce
  at +0x48 and +0x50. 0x46dba10 derives the address after checking
  the 100-byte name bound. The MsgPack input omits the fee. Amount
  checks precede the caller-vault check (0x81 for mode 2 and 0x18
  otherwise). The derived key must be absent from every DEX and the
  spot table (0x3bfcf60). See RE-005-node115-vault-address-derivation
  and RE-001-node115-vault-create-context.
* The direct 0x2c3d6a0 path requires initial USD plus 10,000,000,000
  available (0x15a), then that fee allowance (0x15b). 0x2c3da61
  compares lowercase names before testing the derived address.
  0x44ae320 enforces the inner minimum of 100,000,000 and byte
  lengths 3..50 and 10..250, then initializes the mode-0 row and
  makes the first deposit. 0x447db40 debits the fee. 0x4479590
  computes ordered shares against the full fee and pays the signed
  remainder. The +0x4e0 multiplier and signed clamp feed 0x2a8a8e0.
  Both creator counters lose the fee, the secondary loses the initial
  amount too and both vault counters gain the initial amount. The
  success payload at 0x283b3db includes the new address.
* Arm 44 goes through 0x283c6b0 and 0x2c39ab0. Like creation,
  0x2c3f5e0 brackets the inner operation with saturating +0x58
  increment and decrement. The +0x42a0 clock plus 300 ms rejects
  strictly earlier times. The new clock is stored before amount and
  key checks. A vault caller needs a mode-2 parent and member key.
  Child deposit capacity uses +0x4240 less +0x4248, with usage charged
  on success. The closed check precedes the 5,000,000 minimum.
  0x44ae810 calls through the weight update at 0x44ad9e0. 0x2c40277
  negates the deposit before 0x44812b0 conversion. The withdrawal
  gate at 0x44ab4a0 reads the lockup timestamp, +0xb6 policy,
  0x44abfb0 availability and the special keys at 0x60dc48 and
  0x60dc5c. Its output retains the amount and ratio bits.

## Replay and limits

Python 3.14, Capstone 5.0.7, rustc 1.95.0. The verifier checks 71 FDEs,
complete decoding, 3,704 selected instructions with individual mutation
controls, 6 switch entries, 26 slots and 17 constants. The independent
vector script checks five synthetic encodings and Keccak digests.
Logs substitute `<repo>` for the checkout prefix.

```sh
e=research/work-items/RE-010-node115-vault-dispatch
python3 -B "$e/verify.py"
python3 -B "$e/vectors.py"
(cd "$e" && sha256sum -c MANIFEST.sha256)
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test handler_admission vault
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml
cargo test --offline --locked --release --manifest-path src/action-dispatch/Cargo.toml
cargo clippy --offline --locked --manifest-path src/action-dispatch/Cargo.toml --all-targets -- -D warnings
for c in node115-modify-window-admission vaults l1-shared action-wire exchange; do
  cargo test --offline --locked --manifest-path src/$c/Cargo.toml
done
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test e2e_node_runtime -- --test-threads=1
```

Ten focused tests and 164 dispatch tests per profile passed. The other
suites passed 4, 12, 8, 66, 72 and 10 tests respectively. No captured
program was run. Missing projections and malformed detached rows have
explicit diagnostics. Equity components beyond the signed account base,
other DEX account keys, fee routing, price and valid calendar times are
supplied. The spot rejection at 0x273fb7f leaves the auxiliary word
uncertain. Preparation and restoration, multi-child netting at 0x447adf0
and post-gate withdrawal settlement at 0x44af2f0 and 0x2c407c5 onward
remain separate continuations here. No byte match or milestone credited.
