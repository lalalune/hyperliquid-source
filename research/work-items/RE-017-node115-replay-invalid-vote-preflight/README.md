# RE-017: reject invalid offline replay votes before changing state

Target context is node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. This fixes the input contract of the independently authored `AbciEngine` offline replay model. It does not claim that native #115 rejects a full block in this way.

The model returns `InvalidActionTag` for an input vote without the admitted 0xdd tag, but performed the height advance and earlier vote updates before reporting that input error. A caller retrying after rejection therefore sees a different state. The local integration test restores synthetic height 9999, submits a valid vote followed by an invalid vote, and expects the rejection to leave the height, round and tracker untouched.

At base `e1a6cc9d0d4ea8036c929ef5d640857e99dff502` the test fails: the rejected block has already advanced to height 10000. The fix preflights tags after the existing round and replay-pair checks, before mutating the engine. Existing valid replay tests remain in the full crate suite. Logs are actual offline Rust test output from macOS arm64 with Rust 1.95; no captured binary was executed.

```sh
cargo test --offline --locked --manifest-path src/node115-abci/Cargo.toml invalid_vote_rejects_block_before_state_or_vote_mutation
cargo test --offline --locked --manifest-path src/node115-abci/Cargo.toml
cargo clippy --offline --locked --manifest-path src/node115-abci/Cargo.toml --all-targets -- -D warnings
```

This does not establish transaction rollback for native block execution, other errors, or full replay equivalence. Native vote tag and admission boundaries are separately described by `RE-017-node115-digest-vote-admission` and the fixture's target-bound evidence.

The additional pipeline regression in `pipeline-before.log` was run on prior PR head `26ae415e9`: the direct method rejected the input but the pipeline had already executed its begin/action/end callbacks. The updated preflight runs before those callbacks as well.
