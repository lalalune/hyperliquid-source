# RE-010 #3919 · Open orders after isolated reductions

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

A 10-lot fill reduces the short from −20 to −10. With just the funding
snapshot populated, the Rust position and cash were correct but the
order index retained −20 and a reserve of 1,200,000. After a full close
the account ledger lost the reserve even with open orders remaining.

## Observed on the target

* The call at 0x23ed1bb uses slot 0x64e5ab0 to reach 0x44859a0.
  0x4486085 calls 0x42020f0. The isolated fee is subtracted from position
  +8 at 0x4202342..0x4202361. The equal-size write via 0x4202384 does
  not notify the index. 0x448637d calls 0x4472010, which passes the
  clearinghouse +0xa8 pointer (0x44723aa, 0x4472515..0x447251d) at
  +0x18 of the argument in r8 (0x447253d, 0x447255b).
* 0x42043b1 calls 0x448bc30. In these isolated reductions, the marked
  balance is positive. 0x448bd29..0x448be77 scales post-fee raw USD by
  the closed fraction and truncates. For the short, (1,200,000 − 150)
  × 0.5 = 599,925. Covering 10 at 50,000 adds 99,925 to cash.
  0x42043f4..0x4204407 commits the position and cash. 0x420442c calls
  0x4206f70. With a non-null index and changed size, 0x4207031..0x4207061
  enters 0x4483500. 0x4483519 looks up the user. A different single-row
  asset exits at 0x4483545. On a changed row, 0x4483692 stores size at
  row +0x28 and 0x448377e stores the aggregate at user +0x48 after
  adding the new margin and subtracting the old. The next ledger reader
  at 0x447c45d..0x447c474 takes +0x48 from the same +0xa8 index.
* `static.txt` records exact FDE ranges, hashes, call bytes, selected
  write order, both reductions and a different-asset control. In-memory
  changes to fee subtraction, the size branch and aggregate subtraction
  each alter the 10-lot projection. The size mutation reproduces the
  stale row despite correct balances.

## Reconstruction and limits

There is one observed native index. Rust represents it in either
`margin.leverage_index` or `funding.leverage_users`. Follow the user-level
precedence already used by `perp_trade_limits.rs`, `perp_rest_risk.rs`,
`margin_acceptance.rs` and `funding_settlement.rs`. Select the user before
the asset. Update that existing row and publish the same aggregate
(`perp_fill_size.rs` calls `publish` after settlement, then `perp_retry.rs`
calls `publish_user`). The conflicting-snapshot control checks this Rust
convention. It does not imply two native maps.

This reuses the [position interpreter](../README.md) with synthetic
accounts and one open-order row per user. The aggregate is seeded
independently to observe the delta. Lookup, membership, diagnostics and
fee distribution use the parent packet's hooks. The reader is checked
statically. The Rust tests exercise the fill and publication functions
directly. No matching, fee distribution, full-ledger or live-node
equivalence is claimed.

## Reproduction

From the repository root with the pinned artifact and existing dependencies,
using Python 3.14.10 and Rust 1.95.0 offline, run

```sh
d=research/work-items/RE-010-node115-exchange-perp-fill-positions/isolated-reserve
python3 -B "$d/replay.py" | diff -u "$d/static.txt" -
export RUSTDOC="$(rustup which --toolchain 1.95.0 rustdoc)"
cargo +1.95.0 test --offline --locked --manifest-path src/exchange/Cargo.toml --lib isolated_reduction
cargo +1.95.0 test --offline --locked --manifest-path src/exchange/Cargo.toml
```

`rust.txt` keeps the focused test output from the first test line onward,
then the complete suite result lines. To reproduce the original failure,
apply only the new test file and its module declaration to
`9289ca77bb1adba6e22ef7c0f17c310882fd6f06`. The first full run passed
all 235 unit and integration tests before failing to locate rustdoc.
The rerun with the installed toolchain path passed including doc-tests.
