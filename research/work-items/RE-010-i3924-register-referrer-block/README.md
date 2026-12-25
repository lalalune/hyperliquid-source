# RE-010 #3924 · registerReferrer in a signed block

Component `action-dispatch`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The reference commit is `9c8238245076173cb64643b9d5e19dc931df79d1`.
At that commit the local engine refuses the whole block at action 1 in
[the two-maker test](../../../src/hl-node/tests/trades.rs). The new path runs
index 15 (raw tag `0x95`) in order with the preceding fill.

## Observations in the target

`verify.py` reads the digest-checked ELF through the offline x86 interpreter.
All addresses are virtual addresses. Each of these calls enters a 173-byte
FDE. The first two arms are also checked against slot 15 of relative tables
at `0x60a360` and `0x927b08`. The recording arm is identified by its direct
call and the [router replay](../RE-010-node115-dispatch-arm-emulation/README.md).

| Router | Call | FDE start | Tracker offset |
| --- | --- | --- | --- |
| Central | 0x2bdc1e1 | 0x285c730 | 0x7d8 |
| Timed | 0x55fa0dd | 0x5342cd0 | 0x7d8 |
| Recording | 0x55fb1ad | 0x5342d80 | 0x1348 |

The harness supplies the response destination, string header, 20-byte
account and context in RDI, RSI, RDX and RCX. Each wrapper follows its
relocated call through `0x64e6a38` into `0x3c193d0..0x3c1a24b` when
the length permits. The wrapper supplies zero quota and registration mode.
It returns tag 14 on success. Tag 15 carries a 16-bit error at +16.
The 101-byte cases retain the input pointer at +24 and skip the user lookup,
including when the direct writer would first refuse insufficient credit.

All three copies agreed on 142/142 registration inputs from the
[writer experiment](../RE-004-i3913-register-referrer-emulation/README.md).
That packet supplies synthetic deque and tree layouts, the two real
code searches and wrapped copy, and checked hooks for allocation, libc,
user and map lookups, iteration and insertion. The wrapper and writer
instructions run in the interpreter. The captured executable was never run.

| Outcome per copy | Count | State effect |
| --- | ---: | --- |
| Code exceeds 100 UTF-8 bytes, 0x158 | 5 | No lookup or write |
| Missing or insufficient fee credits, 0xa9 | 72 | No write |
| Already registered, 0xa8 | 23 | No write, including a conflicting code |
| Occupied code, 0xa7 | 12 | No write |
| Accepted | 30 | One record with empty history and zero quota fields, one code entry |

[results.tsv](results.tsv) records the zero-based input index, wrapper tag,
error (0 on success), lookup flag and both insertions read from memory.
The harness checks preservation of previous entries, history headers,
input bytes and owned string buffers. Rust reads the input columns of the
original vectors and these observed changes. It compares the response and
both logical maps, including checkpoint round trips. The writer-only
expected outputs are inappropriate here because its caller controls quota
and checks length first. Six one-byte overlays in [offline.log](offline.log)
change observable results or violate checked call invariants.

## State and limits

The signer class byte at `0x79dd60 + 15` is 3. The local plan uses the
existing known-user, agent, named-account and nonce checks and unit weight.
It calls the [registration implementation](../../../src/node115-referral-code/lib.rs)
on the resolved account. The admitting threshold is 1,000,000, with a
saturating sum across quote-token credits.

The [fill caller](../RE-010-i3929-perp-fills/README.md) at `0x2419ee5`
reaches `0x44896f0` through `0x64e5b40`. The comparison at `0x4489b34`
sends tag 2 to `0x4489dbd`, bypassing the credit call at `0x4489b71`
to `0x3c1a3f0`. These edges are checked statically. The interpretation of
the credit uses [fill scaling](../RE-004-node115-fill-fee-scaling/README.md)
and the [per-token write](../RE-004-i3913-fees-credit-logic-wave1/README.md).
The local main perpetual market adds scaled units on sides with a charge
record, including zero-rate orders. A protected resting maker still gets
DEX volume but no referral credit. Both cases are covered in Rust.

The optional trailing local checkpoint section stores credit rows, referrer
records with history and quotas, and the independent code index. Older
checkpoints carry no evidence distinguishing paid and exempt volume. Their
credit rows start empty. The RE-006 client-ID packet's live source hash for
`ledgers.rs` was refreshed and its tracker replay retested. Its observations
are unchanged.

The measured scope ends at the logical handler result and local state.
No native response serialization, allocation failure, external record stream,
new spot or HIP-3 fill path, referral linkage, or whole-node equivalence is
claimed. No identity comparison or normalization mask was applied here.
No acceptance gate changes. The next question is how a later `setReferrer`
uses the persisted code and updates the account and history together.

## Reproduce

From the repository root on Linux x86-64 with Python 3.14.10 and Rust 1.95.0,
use the checked-in lockfiles. This host uses OpenSSL 3 and GCC 16. The
C++ include supplies fixed-width types to the vendored RocksDB build.
The target and local checks use synthetic fixtures without keys. The
integration suite uses local temporary databases and loopback HTTP.

```sh
export RUSTUP_TOOLCHAIN=1.95.0 CARGO_NET_OFFLINE=true
export CARGO_TARGET_DIR="$PWD/work/dispatch-goal/cargo" CARGO_PROFILE_TEST_DEBUG=0
export CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=4
export OPENSSL_INCLUDE_DIR=/usr/include/openssl-3 OPENSSL_LIB_DIR=/usr/lib/openssl-3
export CXXFLAGS="-include cstdint"
python3 research/work-items/RE-004-i3913-register-referrer-emulation/verify.py
python3 research/work-items/RE-010-i3924-register-referrer-block/verify.py
cargo +1.95.0 test --manifest-path src/hl-node/Cargo.toml --offline --locked --lib -- block_actions::tests trades::tests ledgers::tests perp_ledger::tests
cargo +1.95.0 test --manifest-path src/hl-node/Cargo.toml --offline --locked --test trades --test block_actions --test account_settings
cargo +1.95.0 test --manifest-path src/node115-referral-code/Cargo.toml --offline --locked
python3 -m unittest tests.test_fill_fee_scaling_115 tests.test_node115_referrer_action tests.test_cloid_tracker_restore_115
sha256sum -c research/work-items/RE-010-i3924-register-referrer-block/MANIFEST.sha256
```

To repeat the negative control, apply just the change to
`src/hl-node/tests/trades.rs` on the reference commit in a separate checkout
and run the integration command with `--test trades register_referrer` as
the only test selection. The retained output includes that refusal and the
passing candidate. On the candidate the two makers each earn the threshold
before the first registration. After a restart the other maker gets
`0xa7` and the original nonce gets `0xcd`.
