# RE-011 #3922 · custom error re-entry for nested RPC RawValue failures

Linux x86-64 evm-rpc node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base 9c0648cf6fbbc2e3db08681b3d418e6c5209cd57. Independent MIT Rust.

## Reproduce

Run at repository root on Linux x86-64 with Python 3, Capstone, GNU binutils and rustc 1.95. Uses sibling raw-syntax replay helpers and cached Cargo.lock dependencies. Static analysis and rebuilt code only.

```sh
q=research/work-items/RE-011-node115-evm-rpc-field-identifier-expecting-identity/raw-custom
python3 "$q/replay.py" >work/custom.log && cmp work/custom.log "$q/offline.log"
cargo test --offline --locked --manifest-path src/node115-evm-rpc-field-identifier-expecting/Cargo.toml
python3 -m unittest discover -s tests -p test_evm_rpc_field_identifier_expecting_identity_115.py
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Proof of change: raw-syntax rendered leaf syntax failures directly. raw_custom.rs now routes the buffered visitor through an owned conversion per decoded marker and retains other diagnostics separately. The custom constructor accepts arbitrary text, removes only a complete final position, and creates the tag-zero record. Field offsets 0/8/16/24/32 inferred as tag, string address, length, line and column. Tests check the outer field offsets and record size. No general Rust ABI guarantee.

Runtime logs: offline.log checks the FDE enclosing 0x16b4aef and disassembles the call, converter 0x1742270 and complete 0x5c53f00..0x5c54718 (text VA minus 4096). 0x174233a uses RELATIVE slot 0x64e14f0. Search literal at the RIP destination of 0x5c53f1c, digit checks at 0x5c54202 and 0x5c54358, column immediate at 0x5c54248. Trailing input at 0x5c543aa and overflow at 0x5c5446d or 0x5c54598 reach 0x5c5425c clearing both coordinates. Success shortens the message at 0x5c545e7 or 0x5c54621. The common block stages the fields and requests 40 bytes at 0x5c542cb. Last-match interpretation corroborated by repeated suffix tests against the dependency identified in RE-002-node115-json-error-tables-link.

## Implementation and comparison

Test results: each offline debug and release comparator run checked 15320 messages against serde_core custom errors for serde_json 1.0.154, including every ASCII single-byte substitution, multiple markers, Unicode, signs, long zeros, u64 limits, overflow and trailing input. Also 4355 rejected JSON strings through buffered sequence/map input with zero to four nested conversions. Successful parses excluded. Default map order in comparator. Two complete replays identical. tests.log records 40 Rust passes. Three Python identity tests and earlier raw-syntax replay passed.

## Results and limitations

trials.jsonl preserves exploratory rustc -O sections. Initial String result split recovery and construction (initial.diff relative to final without the two nested inline annotations). Boxed record trials with neither nested function forced inline, then split alone, left separate helpers. Both helpers inlined in final build. Two identical final object sections, offset zero, plain compiler hex and unresolved relocations in offline.log. Raw 2346 vs 2072 bytes. No masks, new registration or gate. Allocation failures, unwinding, dynamic type messages and full caller equivalence remain open. Next trace unexpected type rendering via 0x5c54bd0.
