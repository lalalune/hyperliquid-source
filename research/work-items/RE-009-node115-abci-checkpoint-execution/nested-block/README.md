# RE-009 #3923 · Nested block to compact checkpoint execution

Component abci, Linux x86-64 node #115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Source 00ac8cea93ad65666081c1530cc6210d0d1b9154 plus the engine.rs and checkpoint_execution.rs changes. Offline only.

## Evidence

At ELF VA 0x5a04e71 the outer block +0x18 supplies RAX. The seven subsequent loads in offline.log establish a contiguous little-endian projection from nested +0x10 through +0x43. The unsigned round comparison uses R13 (+0x18) and RDI (+0x20), then RDI is checked against state round. RSI/RDX (+0x28/+0x30) are compared with state +0x18/+0x20. R14 (+0x10) is compared with the outer vector length. The two clock loads (+0x38 and +0x40) feed the contiguous stack argument at 0x5a04fd6. RCX receives R13 before the call to 0x5483850. The RE-017 replay-block-clock check independently follows that argument through signed-date rotation and the later stored-clock drain. See ../ranges.tsv for the apply FDE and check.py for its .eh_frame entry, complete hash, branch targets and five one-bit controls.

## Implementation and comparison

Previously each value had to be supplied separately. The new test alone on base cannot import CompactReplayBlock (before.log). Its from_nested_prefix constructor takes a borrowed pointee and leaves pointer words opaque. The 68-byte minimum follows the highest load and is a safe fixture bound. Native memory validity is assumed. The input method preserves the header count independently of prepared rows and always forwards the clock to apply_checkpoint_block.

The frozen input rejects all 68 short lengths. Five single-byte header changes reach the corresponding count, advancing round, parent round or pair errors with state unchanged. The intact case advances 9999 to 10000 and round 500 to 519, rotates date -1 to 0 before execution, and preserves the high unsigned seconds bit and asymmetric nanos through finalization. Periodic publication matches the existing independent ../vectors raw and linked hashes using the same synthetic leaf and a height-derived MessagePack preimage.

## Reproduce

From root using the locked component, Python and Rust versions in offline.log.

```sh
p=research/work-items/RE-009-node115-abci-checkpoint-execution/nested-block
python3 "$p/check.py"
python3 -B research/work-items/RE-017-node115-replay-block-clock/verify.py
cargo test --locked --offline --manifest-path src/node115-abci/Cargo.toml --test checkpoint_execution nested_prefix
cargo test --locked --offline --manifest-path src/node115-abci/Cargo.toml
cargo test --release --locked --offline --manifest-path src/node115-abci/Cargo.toml --test checkpoint_execution
make verify catalogue-check
```

## Results and limitations

152 debug passes, one ignored, 18 release checkpoint passes. No target execution, compiled comparison, masks, registrations or gate claims. This covers selected in-memory fields only. Prepared actions, routed votes, timer eligibility and complete state serialization remain external. Next trace the ordered group collector from this header count to the existing checked-action executor.

On the source base make verify passed and catalogue-check reported stale shared README.md. No shared files edited.
