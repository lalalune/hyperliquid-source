# RE-010 #3912 · What does VoteGlobalAction EE consume?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 9003e6bdaa2, synced to 994bdb0da5b. Non-UI. The captured ELF
is read as data. All inputs are synthetic.

## Binary evidence

The [earlier dispatch study](../RE-010-i3912-voteexec-queue/) identified a
192-byte row with an optional Bytes field, leaving its meaning open.
The [checkpoint writers](../RE-009-node115-abci-hyper-checkpoint/) and the
[system transaction builder](../RE-011-i3918-system-transactions/) identify
the two queues and what populates the second.

| Executor | EE arm | HyperEvm | l1_to_evm_erc20_queue | ft |
| --- | --- | --- | --- | --- |
| 0x28cd7a0 | 0x28d0789 | +0x1108 | +0x3748 | +0x3760 |
| 0x538cd30 | 0x538fd0f | +0x1108 | +0x3748 | +0x3760 |
| 0x5397b50 | 0x539ab2f | +0x1c78 | +0x42b8 | +0x42d0 |

[verify.py](verify.py) reads the Exchange field 31 source operands and
checks both sums with HyperEvm +0x2640 and +0x2658. The action reader
returns native word 98 and a byte at +8 for EE(false) and EE(true).
The replay feeds these nine bytes into each executor. It then presents
the resulting queue headers and their storage to the corresponding
runtime writer, using the genesis checkpoint for the other HyperEvm
fields. It compares every byte of both named fields with a separate
encoder, including all four wei limbs, three distinct addresses, the token
and the five named members of send_to_evm_data where present.

* All [29 steps](cases.txt) in nine sequences agree across three
  executors and two writer layouts. The last column hashes the full
  emitted HyperEvm record. The state check includes every other byte of
  the 0x6000-byte synthetic owner. An empty ft succeeds without changes.
* Both votes remove the front of ft when present. True discards it.
  False appends it to l1_to_evm_erc20_queue with send_to_evm_data cleared.
  The earlier rows and remaining failures retain their own data.
  Inverting the branch at 0x28d07fe fails the state comparison.
* The tests use spare output capacity and a four-slot deque with wrapped
  and contiguous inputs. Digits identify rows. Odd inputs carry data and
  use a static Bytes vtable at 0x63f3fc0. The replay observes the release
  entry 0x1425740 exactly on steps that remove a row with data. This
  checks entry presence, without counting calls or inferring real buffer
  origins. The writer model retains the checkpoint packet's other-field
  stubs. No new byte match, runtime claim or gate change.

## Rust implementation

The [block planner](../../../src/hl-node/src/block_actions.rs) admits the
[typed vote](../../../src/hl-node/src/global_votes.rs) through the existing
tracker. The [engine](../../../src/hl-node/src/engine.rs) keeps the builder's
failed rows in order when L1ToEvm is configured. The [queue operation](../../../src/hl-node/src/l1_to_evm.rs)
runs only on selection. As for the other optional transfer state, absence
models an empty queue. External callers that build a block without this
state still receive the rows in the block output.

The [local ledger](../../../src/hl-node/src/ledgers.rs) stores nonempty ft as
a trailing section using its existing ERC-20 row encoding. Empty ft leaves
the old encoding unchanged. This is a reconstruction storage choice.
The [vote tests](../../../src/hl-node/src/block_actions/tests/failed_transfer_vote.rs)
check below-quorum state, recovery between votes, both selected decisions,
a truncated message, a cut ledger row and a trailing byte. The
[whole-block replay](../../../src/hl-node/tests/evm_whole_blocks.rs) checks the
retained queue after each block against the accumulated builder outputs.
The existing target comparison of failed records remains in place.

## Reproduce

Use the node #115 artifact and an offline Linux x86-64 Rust 1.95.0
environment with OpenSSL 3 development libraries. Here the system
OpenSSL 4 was rejected by openssl-sys 0.9.107. I used the headers and
shared libraries from the locally cached Arch openssl-3.6.5-1 package
(SHA-256 `be0a07ef3d8ffa878732b138e98dee26559527212cb941fc5f6c282545c787cc`)
with OPENSSL_DIR and LD_LIBRARY_PATH scoped to this build. GCC 16.2
needed the cstdint include for RocksDB. No vendor changes.

~~~sh
p=research/work-items/RE-010-i3912-ee-transfer-queue-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
python3 -B research/work-items/RE-010-i3912-voteexec-queue/verify.py
python3 -B research/work-items/RE-012-i11360-scheduled-freeze/verify.py
python3 -B research/work-items/RE-012-i3927-node-disabler-votes/verify.py
python3 -B -m unittest tests.test_cloid_tracker_restore_115
export CARGO_TARGET_DIR="$PWD/work/limits3912/htarget" CARGO_INCREMENTAL=0
export CARGO_PROFILE_TEST_DEBUG=0 CARGO_PROFILE_DEV_DEBUG=0 CXXFLAGS="-include cstdint"
m=src/hl-node/Cargo.toml
RUST_TEST_THREADS=2 cargo +1.95.0 test --manifest-path "$m" --offline --locked -j4 --lib -- \
  global_votes failed_transfer_vote ledgers::tests l1_to_evm::tests usdc_check::tests \
  refused_evm_block_tests cap_markets_vote hard_policy
cargo +1.95.0 test --manifest-path "$m" --offline --locked -j2 --test evm_whole_blocks
RUST_TEST_THREADS=2 cargo +1.95.0 test --manifest-path "$m" --offline --locked -j2 --test class_transfer evm
~~~

[Offline results](offline.log) retain the static replay and Rust test
outputs. Dependency warnings and build progress are omitted. The
scheduled freeze, disabler votes and client ID tracker manifests now
pin the changed shared Rust files.
