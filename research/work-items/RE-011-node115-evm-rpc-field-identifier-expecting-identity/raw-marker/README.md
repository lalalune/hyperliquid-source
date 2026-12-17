# RE-011 #3922 RawValue rejection in buffered EVM RPC errors

Linux x86-64 evm-rpc #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base 63c78fc79f6ab66e812632621453d212f7eb66c8. Independent MIT Rust. Reuses local raw-objects replay and parser.

## Reproduce

Run at repository root with Python 3, Capstone, binutils and rustc as logged. Offline static parsing and reconstructed probes only. Linked bytes can depend on checkout path.

```sh
s=src/node115-evm-rpc-field-identifier-expecting
d=research/work-items/RE-011-node115-evm-rpc-field-identifier-expecting-identity/raw-marker
python3 "$d/replay.py" >work/mark2 && cmp work/mark2 "$d/offline.log"
python3 "$d/../raw-objects/replay.py" >work/objmark && tail -4 work/objmark | cmp - "$d/regression.jsonl"
cargo test --offline --locked --manifest-path "$s/Cargo.toml"
python3 -m unittest discover -s tests -p test_evm_rpc_field_identifier_expecting_identity_115.py
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Proof of change: Previously all non-string markers and inner failures returned Unsupported. decode_detailed now delivers structured failures through the sequence or map body and buffered value visitor. parse and decode retain prefix-only compatibility for callers without a diagnostic channel.

Runtime logs: offline.log includes checked FDEs, ELF VAs (text offset VA minus 4096), complete helper disassembly and selected caller blocks. 0x16b4ab1 calls 0x17077c0. On non-quotes 0x17078f0 enters 0x17006b0. Its jump table 0x47dfc4 selects literals with advancing comparisons, or unconsumed container tags 10/11. Malformed words bypass formatting with consumed-position tags 5/9. Other illegal bytes use lookahead tag 10. Both number arms call 0x1700040, returning errors directly or dispatching via 0x64e1350 to 0x5c50d80. Float, positive and negative payloads become unexpected tags 3, 1 and 2. See raw-expected for the diagnostic writer. 0x173ed60 only repairs zero line numbers via 0x17009c0. The prefix helper at 0x5c56920 searches for LF, increments the count and subtracts the last line start. Byte column interpretation inferred from these operations. Dynamic search implementations remain open.

On a string, 0x16b4ada enters the fresh parser. Error sentinel takes 0x16b4aef to 0x1742270. Nonzero line selects the format at 0x449418 with offsets +24/+32. The resulting string goes via 0x64e14f0 to 0x5c53f00, which searches for the line suffix and stores the recovered pair in the new 40-byte error. The projection preserves decoded coordinates directly, retaining inner provenance and outer resume offset for inspection. It does not implement arbitrary message suffix parsing. The object caller at 0x1701400 retains the visitor error even if the closing check fails.

## Implementation and comparison

Test results: 139396 static oracle cases at opt 0 and 3 through buffered errors. The oracle reads table destinations, literal characters, whitespace, syntax and type tags from #115. It checks truncated and corrupted identifiers, all ASCII pairs after container openers, integer boundaries, signed zero, malformed exponents, nested markers up to four conversions, malformed outer suffixes and LF positions. Probe output records little-endian u16 line and column, tag and u16 prefix, then u64 payload or nested record for tag 255. Syntax tags add 128. Repeated output identical. Original raw-objects 120985 cases passed at both levels. tests.log records 35 Rust and three Python passes. make verify passed during development. catalogue-check failed on stale shared README.md.

## Results and limitations

combined.jsonl preserves the first experiment including caller recursion (combined.diff relative to current source). Separating that call into fields reduced compiler extents from 1108/868 to 752/599 versus the full 352-byte 0x17077c0 FDE. Complete source symbol hex and offsets in final JSON rows. No masks, registration or gate. Layout, allocation, full formatting and dynamic execution equivalence remain open. Next recover syntax text via 0x5c54e90 and validate the exact line and column suffix.
