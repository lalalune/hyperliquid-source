# RE-011 #3922 Forward poll to eth_sendRawTransaction response

evm-rpc Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 93e8fb4afb3af02633ad343e15dbb3178ad84fc6. Independent MIT change
in src/evm-rpc/src/handlers.rs plus tests. Response derives Clone in
src/node115-raw-response-translation/lib.rs for the cloneable in-memory backend.
No dependency changes. Extends response-forward-poll and the selector and
vtable findings under RE-011-evm-raw-forward-115.

## Evidence

ELF VA observations, FDE hashes, literal bytes, relocation and focused
instructions are in offline.log. 0x16b408f supplies vtable 0x640e940.
The call at 0x16b40a8 uses +24, relocated to 0x17480e0. Tag 4 suspends.
The poll copies 56 bytes at 0x174b04b. On ready tag 3, 0x16b41aa
shifts the first 16 bytes and inserts 1 via 0x453aa0. Overlapping
loads from +15, +23 and +24 carry the rest of the original 32 bytes
into the inline alternative. The error branch retains descriptors and
category/code. The outer caller supplies its ID separately at 0x16b4317.

0x17019e0 calls 0x1767c80, writing jsonrpc, id and either result or error.
0x173dcd2 takes the inline branch to 0x16c1740. Its scalar loop uses
0x455d40 to write lowercase hex and 0x7830 for the prefix. 0x17027d0
writes code and message, skipping data for tag 2. 0x173df46 passes
present data directly to the byte writer. 0x47e30c selects fixed code
arms and 0x170520f reads the custom i32. Kind 0 precedes sending for
selectors below 2, kind 1 is the send failure. See also the sibling
packet for the distinct kind 2 malformed reply.

## Reproduce

From the repository root with Capstone, GNU readelf and offline Rust 1.95

    p=research/work-items/RE-016-node115-raw-response-translation
    y=$p/response-method-envelope
    python3 -B $y/check.py >/tmp/method.log
    cmp /tmp/method.log $y/offline.log
    for name in response-forward-poll response-raw-value response-data-order response-result-selection
    do python3 -B $p/$name/check.py || exit 1
    done
    for crate in src/evm-rpc src/node115-raw-response-translation
    do
      (cd "$crate" && cargo test --locked --offline && cargo test --release --locked --offline && cargo clippy --locked --offline --all-targets -- -D warnings)
    done
    make verify catalogue-check

To replay the old behavior, copy this packet to the same path in a
separate base checkout and run python3 -B $y/check.py --before there.
before.log retains the original commands and first counterexample.
The replay now asks Cargo for JSON artifact paths. The base has no
reply interface, so the probe omits only the queue call in that build.
The old handler returned Keccak of 01 for every pair. All 1301 disagreed.
With the same input digest all 1301 now agree, including 768 success
vectors, fixed and custom code extremes, escaped messages, omitted or
structured data and five corrupt replies. IDs vary independently.
Tests cover batch consumption and rejected requests. tests.log records
24 and 28 passing tests per profile respectively. Strict Clippy retains
the same four evm-rpc failures as response-forward-poll. Raw crate
Clippy, make verify and catalogue-check passed.

## Limits

Only rebuilt Rust executed. FIFO fixture order and treating an empty
queue as failed send are offline choices. Use InMemoryEvmRpcBackend::new
and queue_forward_body before dispatch. The private queue precludes
external struct literals. No live transport, timing, response size limit,
SIMD verification, full ID grammar, native cleanup or compiled comparison.
No gate request. Next trace named bytes and positional byte arrays into
the same handler, including empty input and duplicate fields.
