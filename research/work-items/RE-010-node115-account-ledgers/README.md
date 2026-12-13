# RE-010 · DEX and spot ledger writes during account preparation

Target Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working tree based on `043140db1f03cf49f10d462436a5f385ad28abb3`.
The independent implementation and verification code are MIT. The ELF
was read statically. Only the reconstructed Rust tests ran as native code.

## Question

What does a non-vault move in the [account sweep](../RE-010-node115-account-preparation/README.md)
change before the wrapped vault, stake or split operation can read it?
The code is in `src/action-dispatch/src/account_preparation.rs`,
`account_preparation/{ledger,tests}.rs` and `account_preparation/ledger/tests.rs`.
It reuses the entry calculation in `rewards/scale.rs` via
`rewards.rs`, the spot balance writer, and the root ledger shared with
vaults and sub-account transfers. The mode-four summary in
`src/node115-quantity-source/lib.rs` exposes both words before the
quantity floor. The sweep needs deficits as well as surpluses.

## Instruction observations and reconstruction

* The five wrappers at indices 7, 44, 62, 79 and 91 enter the earlier
  preparation path. The two calls from 0x2a83ef0 are at 0x2a8447d
  with mode 1 (toward spot) and 0x2a84500 with mode 0 (from spot).
  Membership at exchange +0xa18 has already been excluded. Each
  invocation of 0x2a82ea0 sees one DEX index, the original 20-byte key
  and an unsigned amount. 0x2a82f14 takes the token at DEX +0x58.
* At 0x2a83135 the unsigned product by 100 can reject with 0x106.
  A negative signed interpretation of the original amount hits an
  assertion earlier. Mode 1 calls 0x446bdd0 and rejects with 0x34 for
  insufficient quantity. This uses the unscaled reserve. In contrast,
  the preceding sweep's 0x447c3b0 multiplies the same baseline by
  1.01 before truncation. Both call 0x3beb980 in mode 4 and bypass
  reserves for the eight addresses tested at 0x421a520.
* Mode 0 calls 0x3bf4fa0 to test hold plus the scaled amount against
  total, including the unsigned carry test at 0x3bf50bf. Failure
  returns 0x106. Only after these checks does zero exit successfully.
  At 0x2a8348f a second check at 0x3bf4b00 rejects token indices
  outside the metadata vector and otherwise adds to hold. A false
  return jumps to 0x2a835b1, returning 0x1a2 without a balance write.
  A successful reservation is consumed by the debit at 0x2a834cb.
* 0x2a83205 multiplies the positive DEX amount by the binary64 price
  at +0x4e0. NaNs and infinities become zero. The finite product is
  clamped to signed range and truncated. Exactly the signed minimum
  takes the checked negation failure at 0x2a8390a before any writes.
  The remaining value is restricted to [0, 92233720368547758].
  This valuation is separate from the spot entry price. Token zero
  bypasses entry pricing. The map at +0x318 distinguishes present zero
  from absence. 0x3c49360 derives a missing price from the difference
  between token zero's width and the destination token's size decimals.
* The DEX writers 0x4472ea0 and 0x447db40 ensure membership at +0x128
  and update the user's +0x48 base. Position count is unchanged.
  The parent updates the aggregate at +0x4a8. Each write saturates
  independently. Mode 1 repeats its availability check with unchanged
  inputs before the DEX debit. It then calls 0x2a83960, which credits
  spot through 0x3bfa910 and registers the token at exchange +0x610.
  Both sides reach the user index at +0x968. Only the +0x18 word
  changes, by the nonnegative valuation divided by 10,000, added from
  spot and subtracted toward spot. The +0x10 word stays untouched.

## Comparison and limitations

`verify.py` binds 60 FDEs and rejects 3,011 individual instruction
changes, five switch changes, 15 slot changes and 24 constant changes.
`legs.py` uses the repository instruction reader on 14 FDEs, 590,508
steps, with no target code mapped executable. Its hooks model indexed
storage, reports, drops and the base-only mode-four summary. It interprets
the balance arithmetic, reserve check, spot hold probes, metadata and
entry calculations, both DEX writes and both counter updates. Twenty-two
single-byte changes each alter an observed outcome.

Each row of `legs.tsv` supplies direction, DEX, token, amount, base,
reserve, exemption, aggregate, spot total, hold, entry notional, price
override (-1 for absent), token count, binary64 price bits and secondary
value. The outputs are the tag (or `abs` fault), resulting base,
aggregate, total, hold, notional, secondary value and affected indices.
The Rust comparison checks these effects and unchanged primary value
over all 1,536 rows. There are 301 credits, 268 debits, 105 empty
successes, 555 returns of 0x106, 295 of 0x34 and 12 faults. The fault
is represented by InvalidReference(0x4e0). An integration case with a
nonempty position sweeps 42 units from the root, fills 5 of a named
DEX's 8-unit shortfall under its cap, and stakes 70 of the remaining
3,700 spot units. A corruption case checks that a late entry-scale
error preserves the prior credit.

Ledgers uses logical maps and the existing quantity source's checked
position path. Its fresh DEX membership set tracks touches from these
legs. Callers supply coherent existing root and other DEX state.
Allocator layouts, diagnostic delivery and unwinding, mode 2 of
0x2a82ea0, and entry through a vault are outside these two calls.
Class-four BLP mutations still use the Blp interface. No compiled-byte
or whole-component identity credit is taken.

## Replay

Python 3.14.10, Capstone 5.0.7 and Rust 1.95.0 with locked, offline
dependencies. The Cargo logs replace workspace and home prefixes.
The exchange and node tests use independently built Rust, including
local loopback in the node tests.

```sh
e=research/work-items/RE-010-node115-account-ledgers
python3 -B "$e/verify.py"
python3 -B "$e/legs.py"
python3 -B research/work-items/RE-010-node115-account-preparation/verify.py
python3 -B research/work-items/RE-010-node115-account-preparation/moves.py
python3 -B research/work-items/RE-010-node115-staking-deposits/verify.py
python3 -B research/work-items/RE-001-node115-quantity-source/verify.py
cargo +1.95.0 clippy --offline --locked --manifest-path src/action-dispatch/Cargo.toml --all-targets -- -D warnings
for c in action-dispatch vaults node115-quantity-source clearinghouse node115-staking exchange; do
  cargo +1.95.0 test --offline --locked --manifest-path "src/$c/Cargo.toml"
done
cargo +1.95.0 test --release --offline --locked --manifest-path src/action-dispatch/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test e2e_node_runtime -- --test-threads=1
(cd "$e" && sha256sum -c MANIFEST.sha256)
```
