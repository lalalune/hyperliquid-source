# RE-006 #3915 – wide TWAP start event, absent price

Orderbook worker part-orderbook-12. Linux x86-64 #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `03277004f0a6849323ff9bb44abe6c78e3a66f72` plus this packet and
`src/node115-twap-advance/{wide_event.rs,tests/wide_event.rs}`.

## Evidence

Change types: non-ui

Proof of change: The earlier RE-006-node115-twap-advance-source/wide-detail
comparison covers logical price and peer writers. Detail leaves the payload
of None unspecified. The new Rust adapter projects 136 scalar bytes into a
712-byte start event, including that payload. It is compiled by the integration
test via path to preserve prior source manifests. It calls wide.rs for the
spot lookup, scaling and start. detail.rs uses the packed-millis path module
and appends Started. lib.rs uses node115-daycount-date, queues the due key
and inserts through orders.rs. No dependency changes or new library exports.

### Static observations

The indexed 1304-byte writer matches the decoded .eh_frame extent. offline.log
records three FDE hashes, instruction counts and selected disassembly.
0x5a10c55 supplies rsp+0x98 to 0x5182640 at 0x5a10c62. The memcpy at
0x5a10ce6 uses rsp+0x90 and length 0x2c8. Thus detail+8 lands at event+16.
The writer saves order+24 to rsp+128 and reloads it in rbp. At 0x51828ba
the relocated call reaches 0x63efe40. It adds the signed predecessor of
0.5 to duration times 1000 and masks fractional bits by exponent.
For zero rbp both 0x5182908 taken and 0x518299c fallthrough reach
0x51829a2. The tag clears in ecx. Across both paths no further call or
XMM0 write precedes 0x5182a91. Nonzero price instead reaches the division
at 0x518297d and sets ecx to one.

### Interpretation and controls

Absent price carries rounded milliseconds even when minutes saturate or
reset. This is an observed register consequence with no inferred consumer
semantics. The verifier checks local jump destinations, traces the union
of zero-price paths and rejects changing xmm0 to xmm1 or je to jne in
decoded copies. It derives field destinations from memory operands and
uses the helper constants with signed truncation for seven synthetic
vectors. Other fixture values use the prior logical projections.
The rows compare all 712 bytes including 576 sentinel bytes excluded from
the projection. Native name allocation, descriptor, padding, inactive
storage, NaN payloads, unwind and full caller behavior remain open.
The invalid pair case checks adapter error atomicity only. No captured
execution, compiler identity, registered window or gate credit.
0x5182640 remains an unregistered lead for a future native writer.

Test results: make doctor and make verify passed. Rust 1.95.0 passed 16
tests in each profile. Both operand controls rejected. Replay from root.

```sh
make doctor
make verify
p=research/work-items/RE-006-node115-part-orderbook-12-proof
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py" >work/part12.log
diff -u "$p/offline.log" work/part12.log
cd src/node115-twap-advance
rustfmt +1.95.0 --edition 2024 --check tests/wide_event.rs wide_event.rs
cargo +1.95.0 test --offline --locked -j2
cargo +1.95.0 test --offline --locked -j2 --release
```

Runtime logs: offline.log retains static analysis and Rust row hashes,
with duration, price, little-endian payload and minutes before each hash.
