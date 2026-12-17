# RE-011 #3922 · syntax diagnostics in buffered EVM JSON-RPC errors

Linux x86-64 evm-rpc node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base fe15abb6602545d4a59db893181d717b6a0007c9. Independent MIT Rust.

## Reproduce

From the project root with Python 3, Capstone, GNU binutils, rustc 1.95 and cached locked crates. Only rebuilt code runs. Raw results and tool versions in offline.log.

```sh
p=research/work-items/RE-011-node115-evm-rpc-field-identifier-expecting-identity/raw-syntax
python3 "$p/replay.py" >work/syntax.log && cmp work/syntax.log "$p/offline.log"
cargo test --offline --locked --manifest-path src/node115-evm-rpc-field-identifier-expecting/Cargo.toml
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Proof of change: raw_object previously supplied only tags and positions. raw_syntax.rs exposes fixed text and renders nested syntax diagnostics once. The buffered sequence probe supplies a map with the private marker as its first key. See raw-marker for the caller through 0x16b4aef.

Runtime logs: offline.log records three full FDEs (text VA minus 4096), the shared RELATIVE slot 0x64dfef0, both references to format 0x449418 and all signed offsets from 0x945f00. Tags 0 and 1 take dynamic paths. Each other entry sends its pointer and length to writer slot +24. 0x17422b4 and 0x5c54b63 bypass the line/column format if line is zero. The verified fixed data link supplements existing foundation registrations including RE-002-node115-json-error-tables-link.

## Implementation and comparison

Test results: both offline builds agree on all 256 tag inputs including 23 target strings. Swapped table entries and a shortened control-character message fail comparison. Each build checked 261350 rejected inputs against serde_json 1.0.154 via raw_value, including ASCII byte pairs after 16 prefixes, recursion exhaustion, surrogate failures, large coordinates and repeated string nesting. Successful parses excluded. The comparator uses default map storage without preserve_order, and is corroboration only. No production dependencies added. tests.log records 37 passes. Two complete replays identical.

## Results and limitations

Two rustc -O object builds agree. Display of borrowed text differs from boxed error display (122 vs 102 bytes). Last JSON line contains raw compiler section starting at offset zero with pending relocations listed above, no masks. No additional registration or gate. Dynamic invalid types and arbitrary suffix recovery remain open. Next test custom message re-entry including overflowing coordinates.
