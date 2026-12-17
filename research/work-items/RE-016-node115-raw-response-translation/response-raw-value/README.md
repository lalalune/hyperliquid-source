# RE-011 #3922 Embedded JSON in forwarded error data

evm-rpc Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 3dfd10726e17b7df59145d19de684efb2ae9e2b5. Independent MIT Rust
in src/node115-raw-response-translation/{collect,select}.rs. Extends
response-data-order and uses the raw-arrays and raw-literals findings
under RE-011-node115-evm-rpc-field-identifier-expecting-identity.

## Reproduce

Run from root with Python, Capstone, readelf and offline locked Cargo
sources. offline.log records versions, FDE ranges, instruction and
literal bytes, compiler commands and hashes. Only rebuilt Rust executes.

    p=research/work-items/RE-016-node115-raw-response-translation
    python3 -B $p/response-raw-value/check.py > /tmp/raw.log
    cmp /tmp/raw.log $p/response-raw-value/offline.log
    python3 -B $p/response-data-order/check.py
    python3 -B $p/response-result-selection/check.py
    python3 -B $p/response-error-selection/check.py
    cd src/node115-raw-response-translation
    cargo test --locked --offline
    cargo test --locked --offline --release
    cargo clippy --locked --offline --all-targets -- -D warnings

## Evidence

ELF VA 0x16b51e2 requires text via 0x16fe690. At 0x16b5205 the text
enters 0x1700d90 with a fresh cursor and depth word 0x8000. The mask
at 0x1700e41 allows only HT, LF, CR and space before EOF. Failure
including tag 22 returns to the conversion error path. Success still
requires exhaustion of outer pairs at 0x16fd42a. Null inside the text
subtracts five from the sentinel at 0x17012c4, reaching the serializer
at 0x17023e6. Direct null had bypassed conversion at 0x16feceb.

The inner dispatch shares number reader 0x1700040 and scanner 0x5c56b60.
Array recursion uses 0x17010aa. Object dispatch at 0x170134f decrements
depth and calls 0x16b4830. Its first key matches two overlapping SIMD
constants equal to the outer marker. Text then reenters 0x1700d90,
while 0x1700a10 rejects extra members after that single special pair.
Ordinary members use the same insertions as the previous packet.
These edges support reuse of the collector for accepted values. Inner
syntax errors project to NoVariant. Internal error order is unmeasured.

## Implementation and comparison

before.json records the base comparison row with the same corpus. Only
two result-bypass cases passed before. All 6746 now agree with the static
projection. It extracts the marker, depth and whitespace and applies
them to both error shapes, ASCII prefix/suffix sweeps, malformed text,
escaped keys, null, number boundaries, duplicate replacement, extra pairs,
nested markers and depths through 130. Two independent budgets permit
253 nested arrays across a marker. 28 tests per profile and Clippy passed.
Order and result replays passed 8256 and 16915. Historical error replay
still fails on exactly the two superseded expectations recorded in
response-data-order/historical.json. make verify passed on the working
tree before packet finalization. make catalogue-check exited 2 with
"Stale catalogue: README.md; run make catalogue" on unchanged shared files.

## Results and limitations

UTF-8, ordinary allocation and sufficient stack assumed. Extreme decimal
lengths beyond the collector remain a model stop. No runtime, ABI, helper
closure, compiled match, mask, two-build identity, registration or gate
claimed. Next trace the caller of 0x1700bd0 for decode and trailing-error
translation beyond the current Finished outcomes.
