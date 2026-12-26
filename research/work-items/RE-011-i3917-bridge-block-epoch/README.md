# RE-011 · #3917 · Signed block actions across a published validator set

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `6085dd8fa5fde9b08d9656354fdce13d1ee2c067`. This tests the independent
Rust implementation offline. The captured node is only read as data.

## What the block test adds

The [joint oracle](../RE-011-i3917-bridge-joint-sequence/) interprets bridge
operations on one memory image. Its `open_votes_meet_new_stakes` case
selects an epoch between votes. The [new integration test](../../../src/hl-node/tests/deposit_votes.rs)
`open_bridge_votes_use_the_selected_epoch_after_publication_and_restart`
also drives the signed action decoder, begin block, withdrawal fee, validator
history, balances and checkpoint restore. It compares the following boundary
cases in separate temporary stores.

1. Publish epoch 1. Withdraw 2.5 USDC from 3 with a 1 USDC fee. The request
   debits the bridge by 1.5 USDC. Validator keys 1 and 2 cast one deposit
   vote and one withdrawal finalization vote respectively. Both stay open
   (10/125 each). See `0x36ca5b0`, `0x44d83f0` and `0x44d7b10`.
2. Replace the active members and advance one period. Publication opens
   [round 2](../RE-011-i3917-bridge-begin-block-round/) at `0x3688f90`.
   Epoch 1 remains selected. The old signers reach the contract signature
   checks at `0x44d7210` and `0x44d69f0`. Mismatched inner signatures
   return `0x12e` and the new round stays empty.
3. Restore. An epoch 1 vote with 100/125 stake finalizes epoch 2
   (`0x44d7f10`, store at `0x44d80da`). A displaced signer gets `0x2b`
   **in the same block**. Round 1 is pruned.
4. Restore. Check the two outstanding voter sets by key. The new signers
   for the opposite keys cast the second vote on each report. Restore
   again. All three restores check the ABCI state root.

| Epoch 2 weights | Combined stake of keys 1 and 2 | Deposit credited | Withdrawal | Bridge balance in USDC |
| --- | ---: | ---: | --- | ---: |
| 33, 33, 33 | 66/99 | 0 | pending, both voters retained | 8.5 |
| 33, 34, 32 | 67/99 | 7 | finished, votes removed | 15.5 |

Both actions apply in both cases. The decision at `0x422e25f` requires
strictly more than two thirds. Dropping old votes or carrying their
original weights forward would leave the second case undecided.

## Reproduce

Run from the repository root. See [offline.log](offline.log) for the
static oracle, five byte controls, six component crates, the two hl-node
suites and the separate [profile callee](../RE-011-node115-agy-bridge-bvs-callees/)
rebuild. The static oracle is unchanged. The block test uses its invariants,
without claiming trace equality for the enclosing node.

```sh
python3 -B research/work-items/RE-011-i3917-bridge-joint-sequence/verify.py
export RUSTDOC=$(rustup which --toolchain 1.95.0 rustdoc)
python3 -B research/work-items/RE-011-node115-agy-bridge-bvs-callees/verify.py --rebuild --self-test
export CARGO_TARGET_DIR=$PWD/work/bridge-target
for c in src/bridge src/node115-bridge-*; do
    cargo +1.95.0 test --offline --locked --manifest-path "$c/Cargo.toml"
done
export CARGO_TARGET_DIR=$PWD/work/target-hl CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test deposit_votes
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib votes::tests
```

The local OpenSSL 4 headers were too new for the pinned bindings. The run
used `OPENSSL_INCLUDE_DIR=/usr/include/openssl-3` and
`OPENSSL_LIB_DIR=/usr/lib/openssl-3`. The host C++ compiler needed
`-include cstdint` for three RocksDB 8.1.1 translation units
(`blob_file_meta.cc`, `trace_record.cc`, `trace_record_result.cc`).
The run reused the locally built static archive via `ROCKSDB_LIB_DIR`
and `ROCKSDB_STATIC=1`. For a fresh build on this host set
`CXXFLAGS="-include cstdint"` before building hl-node. No vendor files changed.

## Limits

Fixed signature bytes recover the test accounts. No secret keys or chain
actions are used. The integration test exercises **rejected** inner contract
signatures. Separate handler tests check accepted signatures against
[real recovery](../RE-011-i3917-bridge-real-recovery/). The test injects
active members before publication and uses small histories. It does not
exercise a stake change transaction or the native tree representation.
This adds no byte window or progress gate.
