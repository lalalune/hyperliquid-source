# RE-011 #3922 Forwarded result selection through trailing validation

evm-rpc, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base dd239635f4e915df1c266a1d7c4c50b98dfb863a.
Independent Rust in src/node115-raw-response-translation/select.rs, exported
from lib.rs. Before this change callers supplied Decoded or stopped on the
closing brace. Now forwarded consumes object input and emits finished tag 3
or a precise stop at the next alternative, collection or trailing check.

## Reproduce

From root on Linux x86-64 with the pinned ELF, Python Capstone, readelf and
offline Cargo dependencies. Only the new source is executed. Versions,
locked inputs, FDE hashes, raw VA instructions, relocations, generated
corpus and output digests are in offline.log.

    p=research/work-items/RE-016-node115-raw-response-translation/response-result-selection
    python3 -B "$p/check.py" > /tmp/result.log
    diff -u "$p/offline.log" /tmp/result.log
    cd src/node115-raw-response-translation
    cargo test --locked --offline
    cargo test --locked --offline --release
    cargo clippy --locked --offline --all-targets -- -D warnings

## Evidence and results

Extends RE-001-node115-jsonrpc-result-dispatch observations with a fresh
indexed FDE replay and the previously opaque invalid-hex arm. At 0x167aad7
the decoder calls 0x167a940, which searches table 46d50c for FF, stores the
offending byte and zero-based index then sets code 0 at 0x167a987. Thus
the caller's code 3 comparison at 0x16fd972 excludes it. Scalar pairs use
high shift 4 and OR. The rebuilt projection uses that scalar result.
0x17074ee enters 0x1751380. The intervening 0x1705d50 walks pairs in order,
calls 0x5c4eae0 via 0x64e2240 on both halves and writes tag 21. The latter
copies plain numeric and borrowed text records, copies owned text payload,
and recursively processes array records. Assume normal allocation, copy
and cleanup. 0x175140e tests the result alternative before 0x1751436.
0x16fdcac rejects repeated keys. 0x16fce22 advances before conversion, so
0x173fea0 can drop a failed 33rd read and retain the preceding bytes only
when 0x16fd931 sees no remainder. A valid 33rd byte fails at 0x173fea7.

23 tests passed per profile and Clippy passed. 16,915/16,915 comparisons
against static projections include all ASCII substitutions per digit with
and without prefix, signed and unsigned byte limits, invalid elements at
each position, residual input, duplicate and escaped keys. 256 damaged
lookup tables failed the alphabet check. No target execution, normalized
or compiled byte match, two-build identity, vector path proof, allocation
or exception closure, placement or gate proposed. Next resolve 0x16fdf90
and its error child 0x16fe920.
