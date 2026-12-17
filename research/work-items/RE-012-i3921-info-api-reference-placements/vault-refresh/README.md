# RE-012 #3921 vaultSummaries count-triggered refresh

Component info-api. Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working base 73c385d7a14d06447dd07801894a6bacccfd3e26. Rebased over 1c162cd08223525b8274b2dcca09f04d025f8fff and replayed with the concurrent approvedBuilders handler. Independent implementation in src/info-api/src/handler.rs, unchanged Cargo.lock.

## Evidence

Change types: non-ui
Runtime logs: [before](before.log), [offline comparison](offline.log), [HTTP regression](regression.log), [tests](tests.log), [base checks](verify.log).
Proof of change: the previous handler only read a prefilled cache. With a supplied vault table it now computes records from signed equity on a count mismatch and retains them across requests. None means no table supplied, distinct from an empty table that clears old rows.

The first two instructions at ELF VA 0x29694b4 compare cached length in RAX to vault count in R12 and branch to 0x2969615 on equality. Otherwise the future computes records and calls update at 0x2969610 before the clock read. The builder calls equity through 0x64e7920 and converts the signed result at 0x2ed7a47. See offline.log for FDE boundaries, file offsets, bytes, selected source indices in cache order and result hashes. See sibling vault-http/sites.log for request xrefs and RE-012-node115-vault-summaries-cache-read for the helper and relocation trace.

## Reproduce

From root with work/ present, Python 3.12.3 and Rust 1.95.0. Only independent code runs. The x86 interpreter reads authenticated target bytes with the existing cache packet's allocation, growth, clone, memcpy, panic and equity stubs.

    q=research/work-items/RE-012-i3921-info-api-reference-placements/vault-refresh
    bash "$q/before.sh" | diff - "$q/before.log"
    bash "$q/test.sh" | diff - "$q/offline.log"
    bash "$q/../vault-http/test.sh" | diff - "$q/regression.log"
    cargo +1.95.0 test --offline --locked --manifest-path src/info-api/Cargo.toml
    cargo +1.95.0 clippy --offline --locked --manifest-path src/info-api/Cargo.toml --all-targets -- -D warnings
    make verify catalogue-check

## Results and limitations

Each build passed 14 transitions × 9 dates × 4 filters. The replay steps the two branch instructions, interprets builder, cutoff and selection windows separately, then constructs expected wire text independently using the established writer format. It compares all cached TVL bits and every compact response. Reversing JE to JNE in memory changes all 14 transition decisions. Eight replacements include growth and removal to zero. Equal-length updates preserve prior order and values. All 58 previous HTTP cases still pass with the current source hash.

No live reader, lock scheduling, full future execution, equity computation, compiled placement, normalization mask or acceptance gate claimed. Table order and whole creation milliseconds are inputs. Next determine the active table traversal and builder context at 0x2a58040.
