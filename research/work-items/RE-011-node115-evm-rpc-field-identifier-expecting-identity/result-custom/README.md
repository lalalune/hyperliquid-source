# RE-011 #3922 · JsonRpcResult borrowed failure message

Component evm-rpc. Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 4ebc5ff6636c759149c152e069367891b47f635d. Independent MIT Rust, static target analysis.

## Reproduce

From repository root with rustc 1.95.0, Capstone 5.0.7 and GNU binutils 2.42. Only rebuilt probes run. No Cargo dependencies for the probe.

```sh
d=research/work-items/RE-011-node115-evm-rpc-field-identifier-expecting-identity/result-custom
python3 "$d/check.py" >work/result.log && cmp work/result.log "$d/offline.log"
tail -2 work/result.log | head -1 | cmp - "$d/body.jsonl"
tail -1 work/result.log | cmp - "$d/placed.hex"
cargo test --offline --locked --manifest-path src/node115-evm-rpc-field-identifier-expecting/Cargo.toml -q
python3 -m unittest discover -s tests -p test_evm_rpc_field_identifier_expecting_identity_115.py
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Proof of change: untagged.rs previously required an external diagnostic builder. raw_result.rs binds that callback to borrowed text conversion and the owned position-aware constructor. At ELF VA 0x1751458 after both failures the caller supplies 61 bytes at 0x480c41. It stores the returned word at +8. See untagged-fallback for capture and both selection guards. Text file offset is VA minus 4096.

Runtime logs: offline.log gives the checked FDE, caller excerpt, complete 0x17421f0..0x174226b, target slots and compiler disassembly. Empty input selects pointer one. Nonempty input allocates and copies the borrowed bytes. The stack triple reaches 0x5c53f00 via 0x64e14f0. Bindings inferred using raw-owned and corroborated by the separate RE-002-node115-serde-json-helper-link record and ELF relocations. Only memcpy has an external name.

## Implementation and comparison

Test results: two independent optimized ThinLTO runs with 16 library codegen units each passed all eight outcomes including preservation of the original capture allocation, three copy/suffix cases and the target literal comparison. An initial test incorrectly assigned double rejection to mask 7. Capture takes priority, so the corrected mask is 6. A single compilation unit experiment yielded 109 bytes with a direct constructor call and no signed length guard. The separate public library preserves both the guard and GOT call.

The compiler section matches 103/123 bytes raw. body.jsonl lists all five GOTPCREL fields and raw bytes. Apply slot minus field VA minus four in each zero field. placed.hex is the resulting section at offset zero, 123/123 bytes equal without masks. Changing each slot by eight or changing the last message byte fails comparison.

## Results and limitations

Foundation already registers node115-ser-w14-17421f0. No new registration or gate. Capture, child decoders and non-custom capture error representations remain external. No allocator or whole caller equivalence. Next trace the distinct owned error conversion at 0x16b521a.
