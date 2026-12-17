# RE-012 #3921 vaultSummaries HTTP selection

Component info-api, Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 93d9d7279ad134edf88759f4ac6c7ef0b7b2bc8e. Independent Rust in src/info-api/src/handler.rs. Cargo.lock unchanged.

## Evidence

Change types: non-ui
Runtime logs: [original](before.log), [Rust](offline.log), [tests](tests.log), [static replay](target.log), [sites](sites.log), [catalogue](catalogue.log).
Proof of change: the same empty-cache probe now returns 200 [] in place of the metadata placeholder.

ELF VAs from RE-001-node115-integration-20261217/info-query-links and both RE-012-node115-vault-summaries packets. Arm 0x2975b46 polls 0x2969340, which copies a tagged 20-byte leader, saturates the clock subtraction at zero and calls 0x29bb680. The iterator at 0x294ef80 compares leader bytes instead of checking creation time for Some. Ready tag 17 reaches 0x2ef7330. The new path connects the existing cache read to the seven-field writer, preserving order. The injected clock defaults to exchange time for existing callers. Supply wall time explicitly for target comparisons.

## Reproduce

From root with work/ present, Python 3.12.3 and Rust 1.95.0. Only independent programs execute. Target instructions are statically decoded or interpreted with the cache packet's declared stubs.

    q=research/work-items/RE-012-i3921-info-api-reference-placements/vault-http
    for f in research/work-items/RE-012-node115-vault-summaries-{cache-read,response}/verify.py; do python3 -B "$f" --controls; done | diff - "$q/target.log"
    bash "$q/before.sh" | diff - "$q/before.log"
    bash "$q/test.sh" | diff - "$q/offline.log"
    cargo +1.95.0 test --locked --offline --manifest-path src/info-api/Cargo.toml
    cargo +1.95.0 clippy --locked --offline --manifest-path src/info-api/Cargo.toml --all-targets -- -D warnings
    make verify catalogue-check

Both builds pass 53 compact-body comparisons and five local invalid-address controls. Nine of ten selection vectors apply at HTTP level. The missing unfiltered u64::MAX cutoff cannot result from the subtraction. Leader cases use reachable clocks because they bypass time. Nine clock vectors exercise the unsigned threshold. Request spelling, null handling and 422 diagnostics are local conventions. No general JSON validation, concurrency, live state, byte match, masks, registration or gate claimed. Shared README stale. Next connect the count mismatch to refresh.
