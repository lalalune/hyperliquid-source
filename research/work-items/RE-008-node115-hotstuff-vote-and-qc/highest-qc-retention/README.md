# RE-008 #3926 consensus highest QC payload and round advancement

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base b65c6d7aac8a8ab5cbffeed25d86b78ca7a1c526. Independent MIT Rust.

## Reproduce

From repository root with tool versions in trace.log and after.log.

```sh
p=research/work-items/RE-008-node115-hotstuff-vote-and-qc/highest-qc-retention
python3 "$p/trace.py" | diff - "$p/trace.log"
cargo test --manifest-path src/node115-consensus/Cargo.toml --locked --offline
make verify catalogue-check
```

## Evidence

Change types: non-ui
Test results: 57 passed, both shared checks passed, 32/32 single-bit
instruction mutations detected, including all seven load/store pairs.
Proof of change: before.log records the first compiler error on the base
with --test highest_qc. The summary path could only store round and hash.
src/node115-consensus/src/voting.rs now accepts an admitted Certificate
and retains its signature map, pair and all round words on replacement.
Runtime logs: after.log includes Rust test stdout and shared check tails.
trace.log retains raw static VA disassembly, FDE hashes and relocation.

## Implementation and comparison

The handler passes rsp+50 hex to 0x2e08750 at 0x2e09074 and tests AL.
The callee passes +30 and +48..+67 to 0x2e1fe30 before the unsigned
comparison with state+750. Equality in both 16-byte halves bypasses the
alert. For a strictly greater round the destination is state+720.
At 0x2e088f6..0x2e08932 the six vector copies and final eight-byte lane
cover [0,104) without gaps. This supports retaining the entire logical
certificate. Signature ownership and padding are modeled by existing
Rust collection types, without assuming a matching Rust ABI.

Both 0x2e0881e and 0x2e08947 call 0x2e19920 with absent TC.
The independent unsigned threshold there is current round at +ae0.
Round 8 can replace an older QC without advancing round 10. At maximum
round, equal QC rounds can still trigger the reset while the successor
saturates. The tests also separate a last-byte hash conflict from changes
to signatures alone and exercise tree-to-ring replacement and TC clearing.

## Limits

The public highest_qc field now holds Option<StoredQc>. The summary
entry point remains available and a higher summary clears any full
payload. The empty initial state and summary mode are model conveniences.
No captured execution, authentication, allocator/drop or complete handler
closure. No compiled comparison, masks, registration or progress gate.
Next trace the stale-QC branch at 0x2e090f7 and its per-key round update.
