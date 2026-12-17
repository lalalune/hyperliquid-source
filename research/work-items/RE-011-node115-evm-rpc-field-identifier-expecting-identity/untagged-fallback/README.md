# RE-011 #3922 — How does JsonRpcResult retry a rejected variant?

Linux x86-64 evm-rpc node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base fc0c127399e8bdc1e97929eddb47ababe233ea07. Static ELF VA observations and an independently authored Rust normal-return model.

## Reproduce

From repository root with Python 3.12, Capstone 5.0.7, GNU readelf 2.42 and rustc 1.95.0.

```sh
d=research/work-items/RE-011-node115-evm-rpc-field-identifier-expecting-identity
p=$d/untagged-fallback
python3 "$p/replay.py" >work/fallback.log
cmp work/fallback.log "$p/offline.log"
cargo test --offline --locked --manifest-path src/node115-evm-rpc-field-identifier-expecting/Cargo.toml
python3 "$d/verify.py" --self-test
python3 -m unittest tests.test_evm_rpc_field_identifier_expecting_identity_115 -v
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Test results: Five Cargo tests, three Python regressions and five parent controls passed. The initial lib.rs export changed the parent records.json digest pinned by catalogue-check. Replaying with the original library restored those records exactly. The new module builds independently and is included by the Cargo integration test. Shared registry unchanged.

Proof of change: Before this increment only the two child decoders were associated in decoder-owners. The outer FDE [0x1751380,0x17514d6) calls 0x1705d50 then tests tag 0x16. Equality returns the original error word at stack +40 via output +8. Otherwise the same stack buffer is passed in rsi to Success (0x175140e) then conditionally Error (0x1751436). A first word other than 0x8000000000000001 branches to the common 104-byte copy. Each rejection passes the scratch result to 0x174d1d0. Two rejections lead to 0x17421f0 with 61 bytes at 0x480c41. The buffered paths converge at 0x17514a7 for 0x174e8c0.

Runtime logs: [offline.log](offline.log) records the full FDE disassembly, input hashes and both Rust runs. Only independently compiled Rust runs. No captured execution.

## Implementation and comparison

src/node115-evm-rpc-field-identifier-expecting/untagged.rs implements decode_result with borrowed content and callbacks. The trace harness builds against a fresh rlib twice with edition 2021, optimization 3 and overflow checks. Replay follows decoded jumps with equality inputs 1, 2 and 4 for capture, Success and Error. P means propagated capture error, S and E mark attempts, D and C model rejected-result and content cleanup, M marks the combined error. Cleanup roles are inferred from arguments and control flow. The diagnostic is read from the target. Outcome labels follow the selected call path.

## Results and limitations

8/8 combinations per build cover four distinct normal paths, including ignored later bits. Reversing each branch independently breaks 8, 4 and 2 comparisons. A changed diagnostic fails. No machine code equivalence, masks, registration or gate requested. Concrete capture, map decoding, error layout, allocator effects and unwind behavior remain external. Next reconstruct the key dispatch tables at 0x47ddf4 and 0x47de88 including numeric and byte keys.
