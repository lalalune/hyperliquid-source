# RE-010 #3924 · Assign a registered referral code in a signed block

Component `action-dispatch`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference commit `44bd7cef05220855a2d7d6da98868adbf385129f`.
Which writes does `setReferrer` retain on rejection or success, and when
does the next fill see the link?

## Observations

The [decoder trace](../RE-010-set-referrer-path-115/README.md) identifies
index 26 and raw tag `0xa0`. [verify.py](verify.py) checks the class byte
`03` at `0x79dd60 + 26`, the six direct `e8` calls, the exact unwind ranges,
each `ff 15` call through slot `0x64e50b0`, and its relative relocation to
`0x3c17590..0x3c17fb9`. Addresses are ELF VAs, ends exclusive.

| Router | Call to outer | Outer start | Call to inner | Inner start | Fee tracker |
| --- | --- | --- | --- | --- | --- |
| Central | 0x2bdb029 | 0x2c1b320 | 0x2bdc7a4 | 0x23853b0 | context +0x7d8 |
| Timed | 0x54a426c | 0x5514570 | 0x55fa6a1 | 0x532ec80 | context +0x7d8 |
| Recording | 0x54a37fc | 0x552a690 | 0x55fb771 | 0x532ebc0 | context +0x1348 |

Outer and inner are separate paths to the same core. RDI holds the reply
and RDX points to the 20-byte account. The outer path takes context in RSI
and the String header in RCX. The inner path reverses these two arguments.
Context +0x60 supplies three packed UTC words. The outer account maps start
empty. A separate one-key restricted tree produces `0x120` before either
admission helper. Refusing the first or second helper also bypasses both
the length check and core. These 18 controls cover a valid and a 101-byte
input on each outer path. The synthetic helper refusal is `0x15`.

The interpreter uses the [registration fixtures](../RE-004-i3913-register-referrer-emulation/README.md)
for the two code-index representations and checked libc boundaries.
It follows the compact code lookup at `0x455c290` or the inline tree search,
the compact owner lookup at `0x4556550`, the history search at `0x455a260`,
insertion through `0x4546480` and the cleanup path at `0x3d08df0`.
History is a preallocated four-slot deque, with zero entries or one entry
to replace. Fee-user hash, probe and entry at `0x4717440`, `0x3ee6280` and
`0x4717c50` use checked hooks. The outer gate pairs at
`0x2c202b0/0x2c206b0`, `0x5551140/0x5551540` and `0x5551140/0x5551920`
use checked context and account arguments with injected return words.

The six paths and two layouts agreed on every response and observed write
for 18 boundary cases and 96 cases seeded by the core VA. Tag 15 carries
the 16-bit error at +16. Tag 14 corresponds to core success `0x1a2`.

| Result per path and layout | Count | Observed effect |
| --- | ---: | --- |
| 0x158 | 20 | More than 100 UTF-8 bytes. Retain header at +24 and skip core |
| 0xa6 | 9 | Missing code. Skip user entry |
| 0xa2 | 10 | Own code. Skip user entry even if already linked |
| 0xa3 | 15 | Existing assignment. Leave it alone |
| 0xa5 | 19 | Zero period or exhausted current bucket. 13 newly created rows and 6 existing rows remain unlinked |
| Success without owner profile | 10 | User row present, no binding |
| Success with owner profile | 31 | Consume one place, write history and bind user |

At `0x23853ce`, `49 83 f8 65 72 0c` admits 100 bytes. The comparison
at `0x3c17858` reads the flag at user +0xc4. The period comes from
[tracker +0x170](../RE-004-fees-tracker-field/README.md) at `0x3c179c0`.
A different bucket, including a backwards change, reloads the larger of
the configured quota and 1,000 before decrementing. The floor is
`bb e8 03 00 00` at `0x3c17abf`. The final `c6 81 c4 00 00 00 01` at
`0x3c17eec` sets the flag and the owner follows at +0xc5.
[offline.log](offline.log) records six detected one-byte overlays in
interpreter memory only. No normalization or executable patching was used.

[results.tsv](results.tsv) has one agreed row per case. Code bytes are
hex after x. The index column distinguishes absent (0), self (1), missing
profile (2) and existing owner (3). User states are absent (0), empty (1),
linked elsewhere (2) or linked to the owner (3). Time and period use
milliseconds. A prior history entry starts at 86,400,001 ms. A dash means
no entry. The last field gives the observed date, seconds and nanoseconds.
Core and entry flags measure interpreter reachability.

## Rust comparison and scope

The [block tests](../../../src/hl-node/src/block_actions/tests/set_referrer.rs)
run the same 114 cases through the local plan and check response, quota,
history, index, user rows and their checkpoint round trip. The existing
[core](../../../src/node115-set-referrer/lib.rs) is shared through
`AccountState::assign_referrer`. The [core comparison](../RE-004-node115-set-referrer/README.md)
documents the separate machine-code evidence. The signed block path keeps
the known-user, named-account and replay checks. The baseline rejected the
whole block. The same two requests now yield `0xa6`, then `0xcd`.

The local engine uses `referral_terms_mut()` for the quota period and fee
schedule's referrer share. Both default to zero. A zero period refuses
assignment after a profile is found. A day and 25% are explicit test inputs.
The [existing exchange writer](../../../src/exchange/src/perp_distribution.rs)
now applies the settled charge and volume once per fill. The tests join
[fee scaling](../RE-004-node115-fill-fee-scaling/README.md),
[credit writes](../RE-004-i3913-referral-ledger-writers/README.md) and
[discount selection](../RE-004-node115-referral-rewards-scale-emulation-115/README.md).
A same-block trade records 375,000,000 net fee units and 93,750,000 paid
to the owner. The local `userFees` response uses the linked user's total
first-word credit across tokens below 2,500,000,000. The optional checkpoint
suffix preserves terms, empty and linked users, and nonzero payment fields.
Volume remains in the [registration section](../RE-010-i3924-register-referrer-block/README.md).
The RE-006 manifest tracks the edited ledger source. Its pin and replay
were checked again.

These are logical state comparisons with synthetic accounts. The outer
restriction controls establish call order only. The local block runner
does not reconstruct those maps or all gate internals. Heap growth, deep
history trees, native reply serialization, new spot and HIP-3 integrations,
production tracker initialization and whole-node identity remain open.
The next check is a populated owner history across a representation change.
No milestone or identity gate changed.

## Reproduce

Use the repository root on Linux x86-64, Python 3.14.10 with pyelftools
0.33, GNU objdump 2.47, Rust 1.95.0, GCC 16.2.1 and OpenSSL 3. The C++
include supplies fixed-width types to the vendored RocksDB build. Only
local temporary databases and loopback HTTP are used in integration tests.
The captured node and visor were never executed.

The reference revision added the path dependency
`node115-msgpack-number-identifier` to `node115-action-enum-variant-matchers`
in `1cce530c75f`. All three commands using locked Cargo metadata refused
that revision. Running the same metadata command once without `--locked`
in each affected crate restored just the missing local edges and package
entries. No dependency version changed.

```sh
export RUSTUP_TOOLCHAIN=1.95.0 CARGO_NET_OFFLINE=true
export CARGO_TARGET_DIR="$PWD/work/dispatch-goal/cargo" CARGO_PROFILE_TEST_DEBUG=0
export CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=4
export OPENSSL_INCLUDE_DIR=/usr/include/openssl-3 OPENSSL_LIB_DIR=/usr/lib/openssl-3
export CXXFLAGS="-include cstdint"
p=research/work-items/RE-010-i3924-set-referrer-block
python3 "$p/verify.py"
for crate in hl-node action-dispatch exchange
do
  cargo +1.95.0 metadata --offline --locked --manifest-path src/$crate/Cargo.toml --format-version 1 >/dev/null
done
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib -- block_actions::tests trades::tests ledgers::tests fee_tiers::tests perp_ledger::tests
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test trades --test account_settings --test block_actions
cargo +1.95.0 test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test handler_admission --test replies
cargo +1.95.0 test --offline --locked --manifest-path src/exchange/Cargo.toml --lib perp_distribution
python3 -m unittest tests.test_re010_set_referrer_115 tests.test_set_referrer_fee_115 tests.test_fill_fee_scaling_115 tests.test_cloid_tracker_restore_115
sha256sum -c "$p/MANIFEST.sha256"
```

For the baseline, use the reference revision with only the three lockfile
deltas and `set_referrer_refuses_just_the_missing_code_and_charges_the_nonce`
from [the integration tests](../../../src/hl-node/tests/trades.rs). Run the
same node test command selecting only `--test trades set_referrer_refuses`.
The retained log includes that failure and the candidate results.
