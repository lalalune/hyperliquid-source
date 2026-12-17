# RE-011 #3922 Forwarded error objects through serialization

evm-rpc Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 95fea69263b00abce0f4dd77e26c915d035156d5 stopped at BeforeDataObject
for every object in selected data. Independent Rust in
src/node115-raw-response-translation/select.rs connects the visitor
semantics studied in RE-011-node115-evm-rpc-field-identifier-expecting-identity/data-map
to the byte-producing RE-016 caller.

## Reproduce

Repository root on Linux x86-64 with Python, Capstone, readelf and locked
Cargo dependencies. offline.log records versions, commands, source hashes,
FDE digests, selected raw instructions and fixture digests. Only local Rust runs.

    p=research/work-items/RE-016-node115-raw-response-translation
    python3 -B $p/response-data-order/check.py > /tmp/order.log
    cmp /tmp/order.log $p/response-data-order/offline.log
    python3 -B $p/response-result-selection/check.py
    python3 -B $p/response-error-selection/check.py
    cd src/node115-raw-response-translation
    cargo test --locked --offline
    cargo test --locked --offline --release
    cargo clippy --locked --offline --all-targets -- -D warnings

## Evidence

ELF VA 0x16fd3dc calls 0x16b5100. Only the first key is tested against
the overlapping literal loads at 0x47c3e0 and +14. Later keys use
0x16fe790. Both paths enter 0x172d810. Same length and bcmp equality
select replacement at +24 in an existing 104-byte row. Append at
0x172dd3b uses the previous count and increments it at 0x172dd96.
The error serializer edge 0x17023e6 reaches 0x173ea10 then 0x173edc0.
The latter loads the row base and count, quotes each key, recurses at
+24 and advances another 80 bytes. Thus a separate ordered vector and
lookup index preserve iteration across replacement. The static oracle
uses Python insertion order with extracted delimiter bytes.

## Implementation and comparison

before.json retains the final comparison row from the same script against
base Rust (expected assertion failure, 8256 differences). Afterward
8256/8256 agree across both error forms. Covers all ordinary-first products
through four keys, 30 one-bit marker changes, nested replacements and
512 descending keys. Keeping first values would change 2275 key tuples.
26 tests per profile and Clippy passed. Prior result replay passed 16915.
The historical error check intentionally fails its old assertion on exactly
two stops, now emitting {} and [{}] (historical.json). Its inputs remain intact.

## Results and limitations

UTF-8, successful allocation and normal returns assumed. No compiled match,
mask, ABI, hashing, relocation closure, placement or gate claimed. Next
recover first-key RawValue parsing through 0x1700d90 and the remainder check.
