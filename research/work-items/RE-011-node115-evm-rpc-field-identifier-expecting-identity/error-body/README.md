# RE-011 #3922 — Buffered JsonRpcError caller

Linux x86-64 evm-rpc node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision 4447fedf41f1c16ebd377c411c4a8f8f909983cc. Independent MIT Rust, no Cargo.lock changes. Replay uses sibling message-value disassembly setup.

## Reproduce

From repository root, Python 3.12, Capstone 5.0.7, GNU binutils 2.42, rustc 1.95.0. Only probes built from Rust run.

```sh
s=src/node115-evm-rpc-field-identifier-expecting
d=research/work-items/RE-011-node115-evm-rpc-field-identifier-expecting-identity/error-body
python3 "$d/replay.py" >work/body.out && cmp work/body.out "$d/offline.log"
cargo test --offline --locked --manifest-path "$s/Cargo.toml"
python3 -m unittest discover -s tests -p test_evm_rpc_field_identifier_expecting_identity_115.py
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Proof of change: earlier map-keys, error-code and message-value probes ended at isolated projections. error_body.rs now connects them. Parent ELF VA 0x16fe0cf supplies the map value at +32 to 0x16fe920..0x16ff3b2. Full FDE and focused parent bytes in offline.log. The first word's high bit alone signals failure. Normal stores put message at +0, optional data at +24 and code at +96.

Tag 20 consumes 32-byte slots. Code precedes the length-one test. Message precedes the length-two test. A third item precedes the end-pointer comparison at 0x16ff119. Extra items take 0x16ff2d7, recompute total length, call 0x173d830 then release the assembled result via 0x17048c0. Thus a failing third conversion wins over trailing length. Tag 21 iterates 64-byte pairs. The numeric table at 0x47df30 selects guards before reading values. Duplicate branches lead to 0x16ff1a7, 0x16ff1fe and 0x16ff255 with separate name references. End tests at 0x16fed40 and 0x16fed47 prioritize missing code over missing message.

Both forms skip data tags 16 and 18, dereference +8 for 17, otherwise pass the original slot to 0x16fd260. In the map the high-bit sentinel plus six denotes unseen, plus five denotes absent. Explicit absence therefore still rejects a repeat. The helper's plus-five failure is handled separately at 0x16fed24 and 0x16fee5f.

Runtime logs: offline.log includes raw instructions, FDE hashes, literal bytes, routes, stream digests and final JSON metrics. tests.log retains offline Cargo stdout.

Test results: 14 Rust tests, three Python regressions, make verify and make catalogue-check passed. Replay reproduced twice.

## Implementation and comparison

Input contains resolved borrowed slots. The third converter is an injected callback. Value names and diagnostic categories are inferred. Static oracle extracts numeric dispatch destinations, optional branches and length limit, with manually translated precedence. Fixture IDs in probe.rs encode the key index in the upper bits and a synthetic value choice in the low five bits. IDs 0 and 1 select signed and unsigned all-ones dwords, 2 and 3 select valid and malformed bytes. 16–18 select optional forms. Opaque callback fixtures include failure 31 and wrapped payload 42. IDs are local to the probe.

All outer tags, products of eleven map entries through length five, nine sequence choices through length four and additional data cases gave 184855 matching status and callback pairs per build at rustc opt levels 0 and 3. Forwarding absent values instead changed 43234 outcomes. Tests separately exercise named keys, mixed key encodings, one-level unwrapping and release after trailing length.

## Results and limitations

Semantic comparison only. No compiled window, masks or gate requested. The module is compiled by tests and probes. Raw ABI, allocator, unwind paths, diagnostic construction, data decoding and wire reachability remain outside this result. Next resolve the concrete data helper at 0x16fd260.
