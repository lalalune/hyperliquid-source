# RE-009: revoke stale markers before offline shard checkpoint replacement

Target context is node #115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. This repairs the independently authored offline shard checkpoint helper. It does not claim native crash or concurrency semantics.

The helper creates a per-family synthetic shard checkpoint and writes a generic and typed completion marker. When overwriting a previously complete directory, an error during a later family file write left both previous markers in place even though the new files could be incomplete. The offline tests use those markers to determine whether a checkpoint is complete.

The helper now saves any existing typed marker contents, revokes both markers before replacing family files, restores the typed marker after the files finish, and writes the generic marker last. A failed overwrite makes the old checkpoint unavailable. The existing typed marker retry test remains valid. This does not promise power-loss durability, concurrent-reader exclusion, or atomic rollback of the prior snapshot.

The regression saves an EvmState shard, changes one entry and places a directory at the temporary path to force an overwrite error. At base `e1a6cc9d0d4ea8036c929ef5d640857e99dff502` the generic completion marker remains and the test fails. On the fixed tree both markers are absent after the failure and restored by a successful retry. The full offline node115-db suite, including preservation of pre-existing typed-marker contents, passes. Raw output is from macOS arm64, Rust 1.95; no captured binary was executed.

```sh
cargo test --offline --locked --manifest-path src/node115-db/Cargo.toml --test checkpoint_overwrite_failure
cargo test --offline --locked --manifest-path src/node115-db/Cargo.toml
cargo clippy --offline --locked --manifest-path src/node115-db/Cargo.toml --all-targets -- -D warnings
```

The separate target-bound marker naming evidence is recorded in `research/work-items/RE-009-node115-rocksdb-profiles-and-apply-block-lifecycle/records.json`; this PR does not infer native overwrite behavior from the marker's name.
