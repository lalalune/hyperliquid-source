# RE-011 #3922 Forwarded error alternative and data handoff

evm-rpc, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base b8fd0b33ebcfb9e7c7896d08cb4edbbffc484b34 stopped on every
failed result at BeforeErrorAlternative. Independent Rust in
src/node115-raw-response-translation/select.rs now accepts both error
shapes, maps invalid alternatives to NoVariant and forwards selected
errors through finish_decoded. Follows the RE-001-node115-jsonrpc-result-dispatch
field evidence and the existing RE-016 translation evidence.

## Reproduce

Root on Linux x86-64, Python with Capstone, readelf, pinned ELF and locked
offline Cargo sources. Only rebuilt code runs. Versions, hashes, raw
instructions and VA ranges (indexed FDE boundaries), corpus and actual
output digests in offline.log. Reuses the adjacent result packet's loader.

    d=research/work-items/RE-016-node115-raw-response-translation
    python3 -B "$d/response-error-selection/check.py" > /tmp/errors.log
    diff -u "$d/response-error-selection/offline.log" /tmp/errors.log
    python3 -B "$d/response-result-selection/check.py" > /tmp/results.log
    tail -1 /tmp/results.log
    cd src/node115-raw-response-translation
    cargo test --locked --offline
    cargo test --locked --offline --release
    cargo clippy --locked --offline --all-targets -- -D warnings

## Evidence

At 0x1751436 the second attempt calls 0x16fdf90. Exact error keys lead
to 0x16fe0cf calling 0x16fe920. Tags 20 and 21 distinguish sequence
and map. Both reach 0x1705900. Table 0x47e33c routes tag 4 to the unsigned
0x7fffffff check, tag 8 to the sign-extended low DWORD equality check.
This closes the code helper's status question for these inputs. It writes
a full DWORD 0 or 1 so the two callers' byte and DWORD tests agree.
Text goes through 0x16fe790. Count two defaults data, three consumes it,
and 0x16ff11c rejects a remainder. The map tracks missing separately from
explicit null, testing duplicates at 0x16fecce. Tag 18 at 0x170656d
survives 0x5c4eca4 and selects absence at 0x16feceb or 0x16fee40.

For present data, table 0x47dcec directs scalar tags to the observed
payload stores. 0x16fd5ba recurses over 32-byte elements and writes
72-byte values. Nested null retains its own tag. This distinction reaches
0x17023d1 and the serializer call at 0x17023e6. The independent oracle
derives categories from 0x47e0ec and the exceptional comparisons.

## Results and limits

10,087/10,087 static comparisons passed including 2,540 single-byte
key corruptions, duplicate/null controls, out-of-range and floating codes,
fallback and precedence. 16,915/16,915 prior result comparisons replayed
with identical output digest and only the new select.rs source hash changed.
25 tests per profile and Clippy passed. No masks, compiled body matches,
two-build comparison, placement or gate claimed. UTF-8 JSON, successful
allocations and ordinary cleanup are premises. Error allocation, diagnostics,
native layout identity and exceptions remain open. BeforeDataObject
is a model stop, including inside arrays. Next trace 0x16fd3dc into
0x16b5100 for object key classification and iteration order.
