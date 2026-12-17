# RE-011 #3922 — JsonRpcError message conversion

Linux x86-64 evm-rpc node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 14446d48a93ed3952ba47dfa780469a9e1fc1ef2. Independent MIT Rust,
replay adapted from sibling error-code. Cargo.lock unchanged.

## Reproduce

From root on Linux x86-64 with Python 3.12, Capstone 5.0.7, binutils 2.42 and rustc 1.95.0, only reconstructed probes execute.

```sh
s=src/node115-evm-rpc-field-identifier-expecting
d=research/work-items/RE-011-node115-evm-rpc-field-identifier-expecting-identity/message-value
python3 "$d/replay.py" >work/msg.out && cmp work/msg.out "$d/offline.log"
python3 "$d/link.py" >work/msg.link && cmp work/msg.link "$d/link.log"
tail -1 work/msg.link | cmp - "$d/placement.json"
cargo test --offline --locked --manifest-path "$s/Cargo.toml"
python3 -m unittest discover -s tests -p test_evm_rpc_field_identifier_expecting_identity_115.py
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Proof of change: previously only code decoded. ELF VA 0x16fe9f1 and 0x16fec77 call the complete 0x16fe790..0x16fe91b FDE. Table 0x47dee4 selects tags 12/13 with pointer and length at +16/+24 or +8/+16. Tags 14/15 use those respective layouts through GOT 0x64dfca8 resolving to the UTF-8 validator at 0x16815e0 (see RE-001-startup-utf8-result-115). Success copies nonempty input via memcpy, or uses pointer 1 for empty, with capacity equal to length. Invalid bytes carry tag 6 and the original slice. Other types use 0x1704de0. Both set bit 63 alone in the first word and return a diagnostic in the second. Their distinct descriptors converge at +24 on 0x16f0fd0.

Runtime logs: offline.log records full converter disassembly, xrefs, table, relocations, input and output hashes. link.log retains both writer builds. tests.log records Cargo results.

Test results: 11 Rust and three Python tests passed. Both comparisons reproduced. Base make verify and make catalogue-check passed.

## Implementation and comparison

message.rs models four resolved slice forms. Ownership names inferred from offsets. The static oracle uses table destinations, validator width bytes and manually translated continuation limits. It checks all tags, all lead/second pairs for both byte forms with minimal suffixes, truncation and late failures. Both opt levels matched 131594 cases including 92042 invalid bytes. Mutating the first tag failed comparison.

message_expected.rs compiled with rustc --edition=2021 --crate-type=lib -Copt-level=3 -Coverflow-checks=yes -Crelocation-model=pie -Ccodegen-units=1 --emit=obj. GNU ld places the literal at 0x459940 resolving PC32 at +14. Both builds improved from 21 to 25 raw equal bytes out of 25 without masks. Shifted placement, changed opcode and changed text fail.

## Results and limitations

Controller candidate in placement.json, complete FDE [0x16f0fd0,0x16f0fe9), shared serialization dependency pending review. No first-party or gate claim. Conditional layout, unresolved dynamic writer. Converter has semantic evidence only. No raw pointer, allocation failure or concrete error ABI modeling. Next connect code and message with optional data in the caller.
