# RE-011 #3922 RawValue diagnostic writer

evm-rpc on Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base 5521efd03e702eae310b225175c00277ffb54ddb. MIT Rust, reusing the local message-value comparison and visitor interface.

## Reproduce

From repository root with tools in offline.log, no captured execution.

```sh
d=research/work-items/RE-011-node115-evm-rpc-field-identifier-expecting-identity/raw-expected
s=src/node115-evm-rpc-field-identifier-expecting
python3 "$d/replay.py" >work/check3922expected && cmp work/check3922expected "$d/offline.log"
tail -1 "$d/offline.log" | cmp - "$d/placement.json"
rustc --edition=2021 --test "$s/raw_expected.rs" -o work/expected3922 && work/expected3922
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Proof of change: The marker string reader passes 0x640bc90 in rdx into 0x17006b0. Its unexpected-value call via 0x64e0900 reaches 0x5c54bd0. The second formatting operand pairs the saved rsi/rdx with 0x5c57950, which jumps through +24. R_X86_64_RELATIVE resolves that slot to 0x1740000. That writer loads nine bytes from 0x946226 and forwards to another dynamic slot. ELF VAs, text file offset VA minus 4096. Selected xrefs and full formatter, adapter and writer instructions in offline.log.

Runtime logs: offline.log and tests.log. Static comparison and reconstructed writer only.

## Implementation and comparison

Test results: Writer success and failure propagation passed. Two fresh rustc objects each gave 21/25 equal bytes before GNU ld resolved PC32 at offset 14. Linking only compiler sections at observed addresses gave 25/25 and 9/9 literal bytes twice. Moving the literal one byte, mutating code and mutating text fail comparison. No masks. Repeated replay identical. Base make verify passed. Shared catalogue-check reports stale README.md.

## Results and limitations

Controller candidate placement.json is one complete FDE [0x1740000,0x1740019), offset zero in compiler hex. Shared serialization inferred, conditional on placement. No first-party or gate claim. Dynamic output sink and broader link layout unresolved. Next recover actual marker token rejection and positions before this formatting step.
