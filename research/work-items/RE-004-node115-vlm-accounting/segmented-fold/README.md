# RE-004 #3913 fees | Segment order and sibling volume folds

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base ced92c0aa2dce5839e9fed1404abf9e51eec2fcf. Static observations and independent behavioral implementation.

## Evidence

Change types: non-ui

Proof of change: The previous flat batch required preselected keys. In ELF VAs 0x5ab7f60..0x5ab80cb the leading tag byte at +0x30 selects a 20-byte +0x31 key only for 1. Call 0x5ab7fb3 precedes the full-width tag 2 exit. Next come the +0x10/+0x18 pointer range, the +8 batch only for low dword 1, then the +0x20/+0x28 range. Both loops advance 64 bytes and copy +24..44. Calls 0x5ab803c, 0x5ab8064 and 0x5ab80ae thread RAX via RSI. The single and batch helpers sum perp +80 and spot +64, with raw +88/+72 carries still reported. See sibling scaled-batch-return for relocated Location identities. The fees closure record's gate label is insufficient for 0x561dba0, which adds a seed and returns volume without a threshold test.

Runtime logs: offline.log includes tool versions, FDE fields, complete paired bytes, disassembly and mismatches. Reproduce from repository root with assertions enabled and the crate's locked path dependencies.

```sh
python3 research/work-items/RE-004-node115-vlm-accounting/segmented-fold/replay.py
cargo test --offline --locked --manifest-path src/node115-fees/Cargo.toml -q
```

Test results: 13 Rust tests passed. The static branch walk summarizes loops with synthetic records and compares ordered keys, sum and carry counts for 120/120 cases per caller including repeated keys, empty inputs, tag width and post-saturation lookups. A changed direct call displacement fails comparison. The three full target pairs differ at 8/363, 41/663 and 74/1188 bytes respectively. Only decoded four-byte fields listed in the log are allowed to differ. RIP targets must agree, direct calls agree or map to the paired helpers, and DEX pointer/count offsets are +0x7c8/+0x7d0 versus +0x1338/+0x1340. These are real layout differences.

## Limits

src/node115-fees/src/vlm.rs assumes valid resolved ranges, returning diagnostics and supplied lookup results. Tests in tests/segments.rs use nonzero upper tag bits as width probes without asserting reachable descriptors. No captured execution, native ABI, initialization or unwind claim. Target-to-target comparison only. Rust build identity and two-build comparison unmeasured. No registration or gate requested. Next resolve the singleton lookup feeding the middle batch.
