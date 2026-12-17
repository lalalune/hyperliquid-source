# RE-011 #3922 Missing raw transaction argument data

Component evm-rpc, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 3b3ee2ab8deff6a63824dc6e438a530819475dbc. Independent MIT change to
src/evm-rpc/src/handlers.rs and tests/forward_params.rs. Same Cargo.lock.

## Evidence

offline.log includes linked ELF VA instructions, bytes, relocation, unwind
extents and body hashes. At 0x16b3eca a sentinel selects the empty slice.
0x16b3fac..0x16b3fce collapses the exact two bytes [] to length zero.
At 0x173f56e zero length branches to 0x173f7f8. Two overlapping qwords at
offsets 6 and 0 form the 14 bytes No more params. The caller supplies
the string in r8 alongside Invalid params and -32602.

0x1702517 calls 0x173eb20. Its call to 0x173d560 surrounds the bytes
with 0x22, with no escapes for these characters per the relocated table.
The nonnull result yields tag 1 via cmp/adc at 0x1702604. Table 0x47e0fc
selects category 5 which table 0x47e30c writes as -32602. 0x16b4465
preserves the error and rejoins the envelope path to 0x17019e0.
0x170294d skips data only on tag 2. See also the response-method-envelope
packet for the serialization edges. Infer a quoted data field on this path.

## Reproduce

Run from repository root on Linux x86-64. Versions and exact release build
arguments are in offline.log. Run with --before on the base tree with this
packet present to obtain before.json from the last line.

    p=research/work-items/RE-011-evm-raw-forward-115
    q=$p/missing-forward-argument
    python3 -B $q/check.py >/tmp/missing.log
    cmp /tmp/missing.log $q/offline.log
    python3 -B $p/forward-arguments/check.py
    python3 -B research/work-items/RE-016-node115-raw-response-translation/response-method-envelope/check.py
    cargo test --locked --offline --manifest-path src/evm-rpc/Cargo.toml
    cargo test --locked --offline --release --manifest-path src/evm-rpc/Cargo.toml

## Implementation and comparison

The parser retains exact empty spelling per request, following existing
last-key policy. Missing arguments reuse the poll error serializer.
The offline server probe compares 28 single requests and four batches
to a static projection and asserts no forwards. 32 mismatches before,
zero after. One corrupted detail byte breaks all 32 comparisons.
Both earlier probes replayed with zero mismatches (1603 and 1301 cases)
on the handlers.rs digest in offline.log. Historical logs keep old hashes.
26 tests passed per profile including mixed invalid and successful batch.

No target execution or networking. No compiled comparison, masks,
registration or gate. Absent params mapping to the sentinel and preservation
of raw params spelling by the upstream request decoder are inferred.
Top-level duplicate policy and detailed diagnostics for [ ], null and
invalid named values remain open. Next trace the named error formatter
through 0x173f9b0 including byte position reporting.
