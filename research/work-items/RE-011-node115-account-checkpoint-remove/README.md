# Remove a materialized account from its checkpoint accumulator
HL115-036 / RE-011. Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [persisted account decoder](../RE-001-node115-account-decoder-admission/README.md) identifies the carrier as balance at +0, code hash at +32 and nonce at +64 (offsets here exclude the result tag). It and #1864 concern persisted bytes. The [homomorphic accumulator](../RE-009-node115-lthash-homomorphic-and-hardfork-version/README.md) establishes the lane arithmetic. The missing input is the account element actually removed; #7990 establishes a distinct element for storage slots.

The successful 0x3d48330/0x3d48970 path passes all 72 payload bytes through. The selected delete caller at 0x3c27ba0 passes that payload and the original address to 0x3c29090. The first allocation copies 20 address bytes. The second writes four byte-swapped balance qwords in descending source order, then the byte-swapped nonce, then the two code-hash vectors in original order. It passes two descriptors (20,72) to 0x3d9e820. Thus the 92-byte hash element differs from both the source carrier and a MessagePack serialization. A missing row returns zero directly. On ordinary presence the caller decrements both counters, subtracts the XOF lanes, calls the erase helper 0x3d4c310 and returns one.

Reproduce from the root with Capstone 5.0.7 and python-blake3 1.0.8:

```sh
python3 -B research/work-items/RE-011-node115-account-checkpoint-remove/verify.py
python3 -B research/work-items/RE-011-node115-account-checkpoint-remove/reference.py
cargo test --locked --offline --manifest-path src/node115-abci/Cargo.toml --test account_checkpoint_remove
```

The Python oracle writes balance and nonce as big-endian integers and uses an independent BLAKE3 implementation. The Rust test removes that entire 2,048-byte mask, verifies counters and verifies the two other accumulators. One changed code hash and an absent prior account are controls. The entry receives a materialized account; lookup errors, native deletion persistence and full EVM root parity are outside the tested path.

[Offline verification transcript](offline-log.txt).
