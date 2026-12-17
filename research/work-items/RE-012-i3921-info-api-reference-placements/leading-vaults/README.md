# RE-012 #3921 leadingVaults in InfoApiServer

Component info-api, Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base bff8085d9b2df0db08c50da10fa5bacf2acf27ff. Independent Rust in src/info-api/src/handler.rs shares the existing response/vault_summaries.rs address writer.

## Evidence

Change types: non-ui
Proof of change: request 16 previously returned metadata for all 27 prefixes and controls. Both builds now agree on 25 array responses and two local 422 controls.

The query replay binds 0x2975acc to 0x2a55b20 and tag 19 to 0x2efa530. Both guarded paths call 0x23703e0. The deque advances 208 bytes per key/value pair with value at +24. The alternate path calls 0x2390bf0. First and subsequent matches both test the 16+4 leader bytes at value +160 and closed byte at +180. These fields and the name descriptor agree with RE-012-node115-vault-summaries-cache-read. The collector copies the table key and name. The array loop advances 48 bytes and calls 0x2ed8b10 for each row. Its address and name helpers match RE-012-node115-vault-summaries-response.

The static probe decodes offsets, mask, predicates and key literals, models the two SIMD tests for a zero user, flips each branch independently and uses Python compact JSON for the wire comparison. Fixtures vary every leader byte independently and include closed, child, expired-by-summary-cutoff, empty and escaped names. No time or relationship check appears in the selection. The existing snapshot assumes key equals value address. Inconsistent keys, actual table traversal, locking and hl-node integration remain open. Missing table means empty locally. Next recover separate keys from the two deque spans.

## Reproduce

From root with work/index/node-115-fde.tsv, Linux x86-64, Python 3.12 and Capstone 5.0.7. Rust 1.95.0 with the existing Info API lock and default Cargo profiles. Only independent Rust ran.

    q=research/work-items/RE-012-i3921-info-api-reference-placements/leading-vaults
    python3 -B research/work-items/RE-001-node115-integration-20261217/info-query-links/verify.py | grep -w leadingVaults | diff - "$q/route.tsv"
    python3 -B "$q/static.py" >work/expected 2>work/sites
    diff work/sites "$q/sites.log"
    diff work/expected "$q/expected.log"
    bash "$q/before.sh" | diff - "$q/before.log"
    bash "$q/test.sh"
    cargo +1.95.0 test --quiet --offline --locked --manifest-path src/info-api/Cargo.toml
    cargo +1.95.0 clippy --offline --locked --manifest-path src/info-api/Cargo.toml --all-targets -- -D warnings

Test results: [crate tests and Clippy](tests.log), [two builds](offline.log), [baseline](before.log).
Runtime logs: [selected ELF VA instructions and FDE bounds](sites.log), [query route](route.tsv), [expected](expected.log). No captured runtime. No byte equivalence, masks, registrations or gate changes requested.
