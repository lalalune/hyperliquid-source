# RE-009: prevent mixed offline checkpoint bundles after failed overwrite

Target is Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. This fixes the independently authored `node115-abci` offline bundle helper; it does not claim native checkpoint layout or failure behavior.

The helper uses a completion marker as its load precondition. When an already complete bundle was saved again and the second file write failed, the previous marker remained while new metadata and old hashes coexisted. The loader accepted the mixed image. This blocks reliable offline restore/root experiments.

The test saves a bundle, uses a temporary-directory collision to make the hash-file write fail, and verifies the incomplete image is rejected. It removes the obstruction, saves again and checks the restored bundle. The fix removes an existing marker before beginning file replacement and writes the completion marker only after both replacements succeed. A failed overwrite makes the old bundle unavailable; this does not claim multi-process, crash durability or atomic rollback of the old bundle.

Evidence: the baseline is `e1a6cc9d0d4ea8036c929ef5d640857e99dff502`, the before log reports the actual failing test and loaded mixed state. The after log reports the full offline `node115-abci` test suite. Both use Rust 1.95 on macOS arm64 and the same synthetic failure input. No captured target code was executed.

```
cargo test --offline --locked --manifest-path src/node115-abci/Cargo.toml failed_checkpoint_overwrite_does_not_leave_completed_mixed_bundle
cargo test --offline --locked --manifest-path src/node115-abci/Cargo.toml
cargo clippy --offline --locked --manifest-path src/node115-abci/Cargo.toml --all-targets -- -D warnings
```

The separate native marker naming/selection evidence is in `research/work-items/RE-009-node115-rocksdb-profiles-and-apply-block-lifecycle/records.json`; this fix is limited to the repository's synthetic bundle helper.
