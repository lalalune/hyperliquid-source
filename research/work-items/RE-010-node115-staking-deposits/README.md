# RE-010 · Both staking deposit handlers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3`. MIT. Static offline
reconstruction in action-dispatch/src/{selection,rewards,rewards/deposit}.rs
and tests/{handler_admission,handler_admission/deposit,fallible_handlers}.rs.

## Observations

* Switch entries 62 and 91 reach 0x2c17820 and 0x2c0f810 respectively.
  0x245b670 and 0x2a1eb80 build the same key of kind 4 from the
  +0x80 discriminant and +0x88 token. Missing gives 0x10a. Both wrappers
  run 0x2c202b0 then 0x2c206b0. They load amounts at tag +40 and +8
  respectively and pass the original caller to 0x2c6bbf0.
* 0x2c6bc04 checks the token again. 0x2a8a770 supplies the class.
  Classes below 3, class 4 with +0x7b8 set or another class with
  +0x7b9 set take the direct call at 0x2c6bd65. Otherwise 0x239e390
  runs the two windows from RE-010-node115-vault-dispatch first.
  At 0x2c6bcf0 both token parameters are identical. 0x2c6bd06 calls
  the same inner operation. The return path goes to 0x2a88380 or
  0x2a83ef0 by class even if the amount was invalid.
* 0x2c3d2e0 increments +0x58 with saturation. The limit 0xccccccccccccccc
  is exclusive. The inner token check precedes the zero rejection
  0x30. 0x3bf4fa0 checks hold plus amount against total. Missing
  balance, carry or insufficient total returns 0x2d before stake lookup.
* Exchange +0xfb0 is staking +0x228, also used in arms 11, 34, 61 and
  63. 0x3cd7640 and 0x3f166d0 supply an existing row or create one
  with zero amount and absent lock. Date, seconds and nanos are compared
  in order. A future lock gives 0x141. 0x2c3d43e clears an expired
  lock before checked addition, even when overflow gives 0xc3.
* 0x2c3d451 writes the stake credit. 0x3bf4b00 then checks token
  count and reserves the amount. Failure maps to 0x2d without undoing
  the credit. 0x3bf61d0 supplies a price. 0x3bfa910 decrements both
  total and hold, preserving the preceding hold. The credited token
  set is untouched. Token zero and absent price bypass cost updates.
  With zero entry notional, 0x434f660 prices the remaining amount.
  Nonzero notional below 0x28f5c28f5c28f5c scales by the remaining
  fraction and truncates. Larger values stay unchanged.
* The branch with event variant 22 at 0x3fbb2a0 goes through 0x3fbb38e
  and releases the allocated buffers. 0x2c3d608 stores success 0x1a2
  and 0x2c3d60d performs the common saturating decrement.

## Replay and limits

Python 3.14, Capstone 5.0.7 and rustc 1.95.0 offline. verify.py
checks exact extents and complete decoding of 32 FDEs, 1,182 individual
operand mutations, two switch entries, six relative slots and six data
controls. Logs substitute `<repo>` for the checkout path.

```sh
e=research/work-items/RE-010-node115-staking-deposits
python3 -B "$e/verify.py"
(cd "$e" && sha256sum -c MANIFEST.sha256)
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test handler_admission --test fallible_handlers deposit
cargo clippy --offline --locked --manifest-path src/action-dispatch/Cargo.toml --all-targets -- -D warnings
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml
cargo test --offline --locked --release --manifest-path src/action-dispatch/Cargo.toml
for c in node115-modify-window-admission node115-staking clearinghouse l1-shared action-wire exchange; do
  cargo test --offline --locked --manifest-path src/$c/Cargo.toml
done
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test e2e_node_runtime -- --test-threads=1
```

Eight tests matched the filter including one vault test. Both dispatch
profiles passed 172 tests. Strict Clippy and the other suites passed
(4, 46, 11, 8, 66, 72 and 10 tests). before-exchange.log preserves
an intermediate missing global_actions source file during a concurrent
edit. Retrying once it appeared required no change here.

The host supplies the effective valuation price, the class, consistent
token projections for staking and selection, and account preparation
and restoration around the wrapped call. The same ledger is shared
with reward settlement. Invalid decimal metadata returns a diagnostic
at the conversion boundary. Native panics, event serialization and
allocator behavior are excluded. No captured program was executed.
No byte match or milestone credit added here.
