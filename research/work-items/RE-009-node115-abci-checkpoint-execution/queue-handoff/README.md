# RE-009 #3923 | Publishing the linked checkpoint after apply_block

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `f097a6dede96df2b81c5e5a28c77ac7cd7e805aa` has a stable-guard
preview in `LinkedCheckpoint::handoff`. The [checkpoint execution](../README.md)
returns the checkpoint to the caller. The new `handoff_to` method models
the producer's word updates across an injected push and a wake slot.

## Binary evidence

[Static output](static.log) preserves raw ELF VAs, bytes, six complete
FDE hashes, selected decoded instructions, relocation edges and cleanup
data. No masks or captured execution. The [post-root analysis](../../RE-017-abci-post-root-115/README.md)
establishes the earlier selector and [the receiver study](../../RE-008-hardfork-hashes-receiver-115/README.md)
identifies the 40-byte queue operation.

1. At 0x59ec817 the bridge calls 0x5a6db30. A present result at a
   multiple of 10,000 passes the first gate. Task byte 1 and equal freeze
   each retain the result without a push. The projection assumes the
   selector and gate see the same height and freeze, as in the existing
   preview. A stale freeze below the current height has a separate native
   assertion edge at 0x5a6dd01.
2. 0x5a6dbe5..0x5a6dbfb stages the result's +0x38 height and +0x40
   linked digest. 0x5a6dc04 increments the qword at [task+0x30]+0x10
   with wrapping arithmetic. At [task+0x28]+0x1c0 an odd guard reverses
   the increment at 0x5a6dca3. A failed CAS retries from 0x5a6dc20
   using the newly observed value. An even guard takes +2 unless it is
   2^64−2. That case reaches the abort import via 0x64e02e8, 0x5c9b050,
   0x5c9fd70 and 0x64ec518. The model reports `CounterOverflow` with
   the words as observed at the failure call.
3. 0x5a6dc49 calls 0x581a4f0 with queue +0x80 and the stack payload.
   The helper takes a tail index and publishes the ready bit at 0x581a6a7
   after the payload stores. Allocation failure and index overflow branch
   to separate calls at 0x581a6c8 and 0x581a6d5. The caller tests no
   return status. An ordinary callback return represents successful push.
4. Only afterwards, 0x5a6dc60..0x5a6dc70 retries a CAS OR of 2 into
   queue +0x110. A prior zero takes the callback pair at +0x100/+0x108,
   clears the first word and exchanges the notification word to zero.
   0x5a6dc9e calls through the first word +8 only when present. A prior
   nonzero word keeps the slot. 0x5a6dca8 copies the entire checkpoint
   after a successful push as well as on the retain path.
5. The call-site table at 0x3e94b0 covers both push and wake with
   0x5a6dd1c. That landing pad calls 0x5a4f110 on the input result
   and resumes unwinding. The selected cleanup only checks two buffer
   descriptors. There is no producer counter rollback in that pad.

## Rust scope and checks

`CheckpointQueueWords` groups logical inputs from two objects. SeqCst
atomics and exclusive caller access to an optional one-shot callback
model these transitions. This is an offline producer projection. The
original memory-order annotations, concurrent slot registration, internal
queue storage, receiver, scheduling, final delivery and full native
destructor behavior remain unresolved. The panic test checks the Rust
callback boundary only. A real CAS collision is not forced in the tests.

The empty 9,999 → 10,000 block uses the independent BLAKE3
[vector](../vectors/src/main.rs) for the exact serialized bytes and leaf.
Tests change the guard and notification inside the push and check for
updates made by the wake callback. [Offline results](offline.log) retain
the base failure with only the tests added, the focused run, the suite
summary and six rejected substitutions in disposable copies.

From the repository root with Capstone 5.0.7 and Rust 1.95.0

```sh
p=research/work-items/RE-009-node115-abci-checkpoint-execution/queue-handoff
m=src/node115-abci/Cargo.toml
export CARGO_TARGET_DIR="$PWD/work/abci-handoff-target" CARGO_INCREMENTAL=0 CARGO_PROFILE_TEST_DEBUG=0
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/static.py" | diff -u "$p/static.log" -
cargo +1.95.0 test --offline --locked --manifest-path "$m" --test checkpoint_execution checkpoint_queue
cargo +1.95.0 test --offline --locked --manifest-path "$m"
bash "$p/controls.sh"
```
