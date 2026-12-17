# RE-009: retain offline shard consistency on batch flush failure

Context: node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. This is an independently authored offline KV fixture, not a claim of native RocksDB semantics or atomic multi-family transactions.

The local batch writer first changes every in-memory family, then replaces the affected files one by one. If a later replacement fails, the returned error leaves the failing and not-yet-written families changed in memory. A later successful write could persist an operation the caller was told failed. This makes the offline checkpoint input depend on whether the store was reopened.

The fix snapshots each touched family until its replacement succeeds. On error it retains the already persisted families and restores the failing and later families in memory. It does not make multiple file replacements atomic: an earlier family may already have been persisted when a later family fails. Snapshot cloning adds memory proportional to the touched families.

The synthetic two-family fixture forces a temporary-file failure in the second family. On base `e1a6cc9d0d4ea8036c929ef5d640857e99dff502`, the first family is on disk but the failed second update remains in memory. On the fixed version live and reopened values match after the error and a later successful write. Raw before/after output is retained, from macOS arm64 with Rust 1.95; no captured binary was run.

```sh
cargo test --offline --locked --manifest-path src/node115-db/Cargo.toml --test batch_flush_failure
cargo test --offline --locked --manifest-path src/node115-db/Cargo.toml
cargo clippy --offline --locked --manifest-path src/node115-db/Cargo.toml --all-targets -- -D warnings
```
