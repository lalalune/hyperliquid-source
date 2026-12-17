# RE-012 #3921 extraAgents owner lookup and optional expiry

Component info-api, Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 74956ac000620c692e3a6a5d251fd8aa8e857cdf. Independent Rust in src/info-api/src/handler.rs.

## Evidence

Change types: non-ui
Proof of change: the same four requests previously returned metadata. Both builds now return empty arrays for an empty vector and missing owner, a 21-row array for a match and local 422 for missing user. Only the current build can inject agent rows.

Request 17 routes to 0x2a4f580. Both timing paths call 0x2b7c650 with the expanded reader and query address. The reader looks up the owner at +0x46a8 via 0x4716a30. A miss yields length zero. On a hit, 0x294a930 maps each 56-byte row to 64 bytes without sorting or expiry filtering. It copies the name and 20-byte address from +0 and +36. The date at +24 is a zero niche or a signed year shifted by 13 with ordinal bits 4 through 12. The Rust calculation counts Gregorian days directly. It floors the unsigned nanoseconds and clamps negative milliseconds to zero. Response tag 20 reaches 0x2efb080. The array loop calls 0x2ed7770 for name, address and validUntil. The third helper writes literal null unless tag 1 calls the decimal writer.

The repository x86 interpreter steps the complete normal path from 0x2b7c650 through the singleton lookup and collector. Only allocation and memcpy stubs are reached. The synthetic owner differs in the last byte for the miss. dates.tsv includes both name branches for absent dates, epoch boundaries, leap seconds, century years and signed year limits. The evidence derives JSON keys from RIP references and uses compact Python JSON for the interpreted records. It checks the writer calls statically. Five in-memory mutations affect the two niche branches, owner branch, signed clamp and millisecond multiplier. None modifies the artifact.

The snapshot assumes already grouped valid rows. No validation of malformed calendar fields, multi-owner hash table implementation, lock behavior, diagnostic parity or live hl-node state import. Next trace the writer of the +0x46a8 owner vector to populate the snapshot.

## Reproduce

From root with work/index/node-115-fde.tsv, Linux x86-64, Python 3.12 and Capstone 5.0.7. Rust 1.95.0 with the existing Info API lock and default Cargo profiles. Only independent Rust ran.

    q=research/work-items/RE-012-i3921-info-api-reference-placements/extra-agents
    python3 -B research/work-items/RE-001-node115-integration-20261217/info-query-links/verify.py | grep -w extraAgents | diff - "$q/route.tsv"
    python3 -B "$q/static.py" >work/expected 2>work/sites
    diff work/sites "$q/sites.log"
    diff work/expected "$q/expected.log"
    bash "$q/before.sh" | diff - "$q/before.log"
    bash "$q/test.sh"
    cargo +1.95.0 test --quiet --offline --locked --manifest-path src/info-api/Cargo.toml
    cargo +1.95.0 clippy --offline --locked --manifest-path src/info-api/Cargo.toml --all-targets -- -D warnings

Test results: [crate tests and Clippy](tests.log), [two builds](offline.log), [baseline](before.log).
Runtime logs: [selected ELF VA instructions and FDE bounds](sites.log), [query route](route.tsv), [expected](expected.log). No captured runtime. No byte equivalence, masks, registrations or gate changes requested.
