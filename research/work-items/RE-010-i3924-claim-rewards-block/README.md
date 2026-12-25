# RE-010 #3924 · Claim referral payments in a signed block

Component `action-dispatch`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial reference `e0d5fa9ce2723afcff6a2ae211830e9b0e1e797c`.
The question is which payments `claimRewards` consumes, when they reach
spot balances and the account counter, and which events a block observes.

## Observed control flow

The [decoder analysis](../RE-010-claim-rewards-path-115/README.md) ties
the wire name to ordinal 5 and tag `0x8b`. [verify.py](verify.py) checks
the byte `03` at `0x79dd60 + 5` (known user), the nine direct calls below,
and the six exact FDE ranges. Addresses are ELF virtual addresses.

| Router | Outer call | Outer entry | Call to handler | Nested call | Handler | Fee tracker |
| --- | --- | --- | --- | --- | --- | --- |
| Central | 0x2bdadbd | 0x2c03ed0 | 0x2c041b0 | 0x2bdc41b | 0x2bfb830 | +0x7d8 |
| Timed | 0x54a3ffd | 0x5507b80 | 0x550817c | 0x55fa317 | 0x54e2920 | +0x7d8 |
| Recording | 0x54a358d | 0x550ac60 | 0x550b25c | 0x55fb3e7 | 0x54e3030 | +0x1348 |

RDI is the response destination, RSI the exchange state and RDX the
20-byte account. The handlers pass token metadata at state +0x90 in RCX
and the tracker in RSI through slot `0x64e7a18` to the writer FDE
`0x3c17fc0..0x3c18252`. The outer response maps success to tag 14 and
errors to tag 15 with the word at +16.

The writer reads the user map at tracker +0xb0 and the token map at
row +0xa0. Each cell has 48 bytes. Pending is +8 and claimed is +16.
At `0x3c1811e`, `bf 00 e1 f5 05` loads 100,000,000. The interpreter
follows `0x3c49360`, `0x4217e60` and unsigned division at `0x63efec0`
to calculate the minimum from token zero's width and the selected
token's size and width. `0f 93 c1` at `0x3c18138` includes equality.
A nonzero amount below the minimum or with a quotient too large for a
u64 stays pending. The writer clears each qualifying pending word at
`0x3c18147`, saturates the claimed sum, and appends the original pair.

The consumer starts after that pass. The spot credit at `0x3bfa910`
uses the entry price from the +0x318 map or the metadata fallback.
An explicit zero price leaves entry notional alone. The independent mark
feeds `0x434f790`. Token zero instead divides by 100. An ordinary token's
value is capped at 10^16. Token 1 and HYPE bypass the cap. The central
account helper at `0x2a8a8e0` and the two inline copies add the truncated
value divided by 10,000 to the signed account word at +16. The second
increment is zero. The event label helper at `0x421b2e0` falls back to
USDC for token 0 or the metadata name otherwise. The handler divides
the original amount by the width-indexed scale from `0x7cab68`.

## Comparison and controls

The harness interprets the pinned ELF through the repository's x86
interpreter. It reuses the [writer fixtures](../RE-004-node115-referral-rewards-scale-emulation-115/README.md)
and the [tree builder and reader](../RE-004-i3913-referral-ledger-writers/README.md).
The earlier writer fixture's minimum and price hooks are superseded by
the actual arithmetic instructions here. The mutable iterator at
`0x4506370` visits a wrapped deque or a height-one tree. The three
40-token cases each run in both layouts, with no payments, payments at
the edges and three separators, or nonzero payments on every row.

Each of the six entry paths agreed on the following 131 inputs. Repeating
the three wide cases in tree form gives 804 runs. The 332 records are
counted once across the distinct inputs.

| Handler word | Cases | Observation |
| --- | ---: | --- |
| 0xaa | 8 | Absent user, empty ledger or no nonzero pending amounts |
| 0xab | 8 | Nonzero pending amounts with no eligible payment |
| 0x1a2 | 115 | At least one payment, including mixed outcomes |

[results.tsv](results.tsv) contains the presence bit, ordered input rows,
initial signed counter, token-zero width, hexadecimal status, output rows,
final counter and events. Each row gives key, pending, claimed, spot total
and entry notional. Event triples give key, label and raw binary64 bits.
A dash denotes an empty sequence. The interpreter checks hold, volume,
other fee fields, recipient, tag, context, timestamp and credit order.
The Rust test compares the recorded logical state before and after a
local checkpoint round trip and checks the event fields. No machine
code was transplanted or normalized.

A separate missing-token control hits the bounds diagnostic at
`0x3c49420` in all six paths. The first payment has already cleared pending
and increased claimed from 19 to 100,000,019. The initial spot balance
of 25 is untouched and no event has reached the sink. The experiment
stops there. The local engine restores the whole block on a metadata
fault or a failed database batch. This is an engine rollback test, with
no claim about native unwinding. [offline.log](offline.log) also records
ten detected instruction-byte changes in interpreter memory.

## Implementation and limits

The [block runner](../../../src/hl-node/src/block_actions/claim_rewards.rs)
reads the live fee cells populated by [perpetual fills](../RE-010-i3924-set-referrer-block/README.md).
It passes them in unsigned token order to the existing
[reward handler](../../../src/action-dispatch/src/rewards.rs) and
[writer](../RE-010-node115-claim-rewards-source/README.md).
A successful claim consumes only eligible credit and saves the cumulative
word. Positive cumulative keys identify tokens credited by these claims.
An optional local ledger suffix also persists the account counters and
independent entry and mark inputs. The RE-006 manifest's live ledger hash
was refreshed and its restoration test rerun.

The engine exposes the last committed block's ordered claim events.
They are transient, as are the action results. A fresh request with no
payments returns `0xaa`. Replaying the same nonce returns `0xcd`. On the
reference engine that same input refused the entire block. The same-block
test registers a code, assigns it, trades and consumes 125,000,000 fee
units exactly once. Another test claims for an owner through its agent.

The interpreter checks the two admission calls on the success path and
projects fee-user lookup, hash and entry operations, the credited-token
set, marks, allocation, vector growth, copying, diagnostics and the event
collector. It uses an empty outcome-token book and state tag zero.
The observed boundary is the collector input. The block integration
covers ordinary spot tokens and zero event context. Local prices come
from `reward_prices_mut()`. A missing mark is zero. Outcome labels,
transaction-derived context, external delivery, deeper trees and native
exception handling remain open. Next compare a claim with a populated
outcome book and nonzero context. No identity or milestone gate changed.

## Reproduce

The final comparison uses reference commit
`555a0cf94cbe9a9aede15b0bdc1596abf40f1c92`, after upstream refreshed
the adjacent order-book pin in the RE-006 manifest. The initial and final
reference both refuse the missing-credit test as unimplemented.

Run in the repository root on Linux x86-64 with Rust 1.95.0, Python
3.14.10, pyelftools 0.33, GNU objdump 2.47, GCC 16.2.1 and OpenSSL 3.
The C++ include supplies fixed-width types to vendored RocksDB. The tests
use synthetic data, temporary databases and loopback HTTP. Neither
captured executable was run.

```sh
export RUSTUP_TOOLCHAIN=1.95.0 CARGO_NET_OFFLINE=true
export CARGO_TARGET_DIR="$PWD/work/dispatch-goal/cargo" CARGO_PROFILE_TEST_DEBUG=0
export CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=4
export OPENSSL_INCLUDE_DIR=/usr/include/openssl-3 OPENSSL_LIB_DIR=/usr/lib/openssl-3
export CXXFLAGS="-include cstdint"
p=research/work-items/RE-010-i3924-claim-rewards-block
python3 -B "$p/verify.py"
cargo +1.95.0 metadata --offline --locked --manifest-path src/hl-node/Cargo.toml --format-version 1 >/dev/null
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib -- block_actions::tests trades::tests ledgers::tests fee_tiers::tests perp_ledger::tests engine::evm_kv_atomicity_tests
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test trades --test block_actions --test account_settings
cargo +1.95.0 test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test handler_admission --test replies
cargo +1.95.0 test --offline --locked --manifest-path src/node115-claim-rewards/Cargo.toml
python3 -m unittest tests.test_re010_claim_rewards_115 tests.test_cloid_tracker_restore_115 tests.test_set_referrer_fee_115
sha256sum -c "$p/MANIFEST.sha256"
```

For the negative comparison, copy only the change to
[tests/trades.rs](../../../src/hl-node/tests/trades.rs) onto either
reference revision and run the same node integration command selecting
only `--test trades claim_rewards_rejects`. The harness compares the saved
TSV byte for byte by default. Its `--write` option regenerates it.
