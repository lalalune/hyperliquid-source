# RE-010 #3924 · Staking links in local signed blocks

Component `action-dispatch`. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial reference `b64a2e31a2fb083f504508d2bfbb196827d1177d`.
The final comparison uses `55174832dcdb6074f22ecd42843bfb4411464558`.
The six edited Rust files were identical on both references.

## Question and prior work

Which account can request a staking link, which relationship survives
finalization, and when does the new link affect the selected stake?
The [wire analysis](../link-staking-action-decode-115/README.md) and
[original path](../RE-010-link-staking-path-115/README.md) identify action
11, tag `0x91`. The [state reconstruction](../RE-010-node115-link-staking-source/README.md)
provides the owned transition. The [central](../RE-010-node115-link-staking-wrapper/README.md)
and [other two builds](../RE-010-node115-link-admission-pair/README.md)
already cover entry instructions. No new comparison windows are counted.

[verify.py](verify.py) follows all six paths on the same synthetic keys
and interprets two consumers of the resulting map. The block runner had
refused the action before nonce admission. Its new call shares the
transition in `src/action-dispatch/src/accounts.rs` and reads the current
withdrawal queue's balance index. That index also receives staking deposits.

## Observed in the pinned ELF

These are virtual addresses. The verifier checks the direct calls and
exact FDE lengths of the wrappers, nested entries and prerequisites.

| Layout | Router call → entry | Nested call → entry | Request from outer / nested → prerequisite | Stake / link offsets |
| --- | --- | --- | --- | --- |
| Central | 0x2bdab7c → 0x2c1d070 | 0x2bdc014 → 0x2cf8e00 | 0x2c1d52e / 0x2cf8eca → 0x2c78640 | 0xfb0 / 0x40a0 |
| Timed | 0x54a3dbc → 0x54f56c0 | 0x55f9f10 → 0x58c07d0 | 0x54f5eff / 0x58c089a → 0x5611bd0 | 0xfb0 / 0x40a0 |
| Recording | 0x54a334c → 0x552bfd0 | 0x55fafe0 → 0x58c06e0 | 0x552c80f / 0x58c07aa → 0x5611a20 | 0x1b20 / 0x4c10 |

The signer table at 0x79dd60 gives class 2 (any signer). With tag
0x91 the classifier at 0x36c2fa0 returns class 2 for naming a vault
and the weight function at 0x36c5a80 returns one. The outer wrappers
receive the exchange, caller and payload in RSI, RDX and RCX. The nested
ones exchange RSI and RCX. Payload +0x28 holds the 20-byte peer and
+0x3d selects the branch.

* A request first searches the staking map by the peer key. A missing
  key wins even on self-link. Zero and the maximum u64 both admit a
  present key. Slot 0x64e7f20 resolves to 0x469fa60. The core checks
  equality, the caller's completed link and the peer's completed link in
  that order. It can replace a pending request. The call at 0x469fe49
  writes a tag 0 row under the caller.
* Finalization through slot 0x64e7a80 reaches 0x469fe90 without a stake
  lookup. The peer must hold a pending request naming the caller. A
  completed link of the caller prevents a second match. The calls at
  0x46a0288 and 0x46a02b6 write tag 1 under the trader, then tag 2 under
  the staking account. A competing pending request can remain.
* The output byte is 14 on success (inner 0x1a2) or 15 on error. Each
  error has word 0x16f at +16. The allocated diagnostics distinguish five
  branches. The local block exposes the word. The Rust test also compares
  the typed cause with the text from the corresponding native branch.

[results.tsv](results.tsv) gives the caller and peer suffix bytes, finalize
bit, stake rows (suffix, amount), prior links (suffix, tag, other suffix),
inner status in hex, diagnostic, final links and observed upserts in order.
All keys have prefix 01 through 13 hex. A dash denotes absence.
All 150 inputs agree on both deque heads (0 and 15, capacity 16) and all
six paths. Of 150 distinct inputs, 28 succeeded and 122 preserved the map
on rejection. The observer at 0x3ce1080 reads the actual arguments before
continuing into the writer. The interpreter follows 0x4556850, 0x4559130,
0x4546140 and 0x4572f70 for compact lookups, insertion and movement. The
only action hooks are 20-byte comparison, overlap-safe row movement and
allocation of a diagnostic. Five one-byte controls change either a written
tag or a returned error word. No target file is patched.

## Reading back the relationship

At 0x54c2af0 the [daily selector](../RE-012-i11358-daily-fee-tiers/README.md)
fixture supplies a testnet supply of 10^17, delegated amounts of 10^13
and 7×10^13 for two adjacent keys and four empty requirements. The
delegation lookup records its actual argument. The input callbacks and
other helper boundaries are those of the linked fixture. The
[userFees reader](../RE-012-i11361-user-fees-state/README.md) fixture
now contains a populated compact link map at +0x4c10. The harness runs
0x297b000 through its reply selector and checks both the byte at +0x108
and the JSON field.

| Row | Delegated stake read | Level in basis points | JSON type | Other address |
| --- | --- | ---: | --- | --- |
| Missing | Own | 1 | null | absent |
| 0 | Own | 1 | requested | stakingUser |
| 1 | Peer | 7 | tradingUser | stakingUser |
| 2 | No lookup | 0 | stakingUser | tradingUser |

The engine reads the new relationship immediately. It changes the
selected level only on the next due block. The optional trailing ledger
section preserves prior encodings without links. Decode rejects repeated
keys, self-links, invalid tags and incomplete reciprocal pairs. Those
checks describe reachable local checkpoints. The action tests use
synthetic signed requests and a pending row seeded for the recovered
finalizer. An injected storage error leaves the request pending, both
fee replies intact and the nonce reusable. A successful retry persists
both sides. The RE-006 manifest updates only its existing ledger hash.

Limits include nonempty alias and restriction gates, native tree promotion,
allocation failure, unwinding, deployer deductions, action 85 and live
network behavior. The named-account and replay checks exercise the local
runner. The interpreted comparisons begin at the selected entries.
Neither captured executable was run. No full-scope gate changes.

## Reproduce

Run from the repository root on Linux x86-64 with Python 3.14.10,
pyelftools 0.33, Rust 1.95.0, GCC 16.2.1 and OpenSSL 3. The C++ include
supplies fixed-width types to vendored RocksDB. The [offline log](offline.log)
includes the original refusal and the selected outputs. To reproduce the
refusal on the initial reference, apply only the new test in
`src/hl-node/tests/block_actions.rs` through the second call to `run`
and run the command in the log. The first request fails before any later
checks. The candidate also tests persistence and replay after restart.

```sh
export RUSTUP_TOOLCHAIN=1.95.0 CARGO_NET_OFFLINE=true
export CARGO_TARGET_DIR="$PWD/work/dispatch-goal/cargo" CARGO_PROFILE_TEST_DEBUG=0
export CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=4
export OPENSSL_INCLUDE_DIR=/usr/include/openssl-3 OPENSSL_LIB_DIR=/usr/lib/openssl-3
export CXXFLAGS="-include cstdint"
p=research/work-items/RE-010-i3924-link-staking-block
python3 -B "$p/verify.py"
python3 -m unittest tests.test_link_staking_action_decode_115 tests.test_link_staking_path_115 tests.test_cloid_tracker_restore_115
cargo +1.95.0 test --offline --locked --manifest-path src/node115-link-staking-state/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test handler_admission --test replies
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib -- block_actions::tests trades::tests ledgers::tests fee_tiers::tests perp_ledger::tests delegation::tests user_fees::tests engine::evm_kv_atomicity_tests
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test trades --test block_actions --test account_settings
sha256sum -c "$p/MANIFEST.sha256"
```

The default verifier compares saved bytes. Use `--write` to regenerate only
the TSV from the pinned ELF.
