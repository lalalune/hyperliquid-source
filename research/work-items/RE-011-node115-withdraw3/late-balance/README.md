# RE-011 #3929 #3917 · Withdraw3 balance read after the fee check

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `d088d9fd4d813dd354b617950c942b646b3d6485`.
[The earlier packet](../README.md) supplied the withdrawable quantity as a word.
It covers the comparison. A fallible reader also exposes when the word is needed.

## Evidence and scope

`0x2c3edb0` tests lengths, nonce, amount, bridge funds and destination before
calling `0x4482830` through slot `0x64e7ba0`. There the gross amount in rcx
is saved in r13 and rax. At `0x4482853`, subtracting DEX +0x4c0 sets the
flags. The conditional move preserves them. At `0x448285e`, unsigned below
**or equal** returns 0x5f via `0x44828dc`, skipping the first call in the
function. That call at `0x4482880` goes through slot `0x64e5078` to
`0x446bdd0`. On its return, the gross amount is compared to the result.
Strictly insufficient funds give 0x34 before debit and fee distribution.

[Static output](static.log) records the ELF digest, five complete FDE
decodes, eight relative slots, 35 instruction checks and three rejected
branch edits in detached buffers. It also checks mode 4 and the slot to
`0x3beb980` inside [the quantity reader](../../RE-001-node115-quantity-source/README.md).

The old `src/hl-node/src/withdraw3.rs` evaluated `usd::withdrawable` first.
A single cross lot with positive mark and maximum signed cash loads through
`PerpLedger::with_exchange`, then reaches the reconstruction's NetOverflow
boundary if quantity is requested. This previously suppressed even the
101-byte refusal. The adapter now passes a reader to
`src/action-dispatch/src/withdraw.rs`. A refusal short-circuits it. A
read failure remains a block-level error. Existing callers with a known
balance retain `withdraw::check`. The success writes are unchanged.

The regression pairs that position with refusals 0x158, 0x5d, 0x31, 0x28,
0xbb and 0x5f. For a gross 1,000,000 the reader is skipped at a 1,000,000
fee and reached at 999,999. The test checks cash, unpaid membership, bridge
balance, pending requests and the shared send nonce. NetOverflow is a Rust
stop used to observe reachability. The native diagnostic's eventual result
and the production frequency of this state remain unknown.

## Limits of dispatch integration

`block_actions.rs` selects `Step::Withdraw3` only with a market and the
fee and maps the nested result to Applied or Rejected. This correction
starts at that existing inner adapter. The [class-specific preparation
route](../../RE-010-node115-account-preparation/withdraw3/README.md)
needs the original account class, flags, window parameters and persisted
counters. The adapter's `ledgers.rs`, `PerpLedger::with_exchange` and
`Trading::load/store` do not supply that state. `usd::admitted` supplies
class zero and a temporary admission state. Routing through that helper
would force direct handling, so this work leaves the gap explicit. The
prior unstored gates, reserve and totals are unchanged. No captured node,
network, signing or live transaction was used. No parity gate changes.

## Offline replay

Run from repository root with Python 3.14.10, Capstone 5.0.7, cached
dependencies and Rust 1.95.0.

```sh
p=research/work-items/RE-011-node115-withdraw3/late-balance
python3 -B "$p/verify.py" | diff -u "$p/static.log" -
export CARGO_INCREMENTAL=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_BUILD_JOBS=2
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib withdraw3::tests -- --test-threads=1
cargo +1.95.0 test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test withdraw_emulated
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Offline output](tests.log) keeps the test sections and omits dependency
build chatter. For the baseline apply only the new unit test on the base.
The prior `../mutants.py` was run in a disposable copy because it rewrites
and restores the local Rust file. All 23 source edits were detected.

For the additional control move the 0x5f check from `before_balance` to
after the read and before the 0x34 comparison in `check_with_balance`.
Keep the same comparison and return `Ok(Err(Refusal::Other(Rejected(0x5f))))`.
The 228 fixed-balance rows still pass while the new adapter test fails at
fee equality. Both pass again with the control removed.
