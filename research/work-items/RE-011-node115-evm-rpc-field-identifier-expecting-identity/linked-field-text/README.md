# RE-011 #3922 | Link the two field identifier writers

Component evm-rpc, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference and source revision `7b1575460db65981f2b7b7b0c2d31c869e8ca31c`.

## Reproduce

Run at repository root on Linux x86-64 with Python 3, rustc 1.95.0 and GNU binutils 2.42.

```sh
p=research/work-items/RE-011-node115-evm-rpc-field-identifier-expecting-identity/linked-field-text
python3 "$p/replay.py" > work/field-link.log
diff -u "$p/offline.log" work/field-link.log
cargo test --offline --locked --manifest-path src/node115-evm-rpc-field-identifier-expecting/Cargo.toml
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Test results: Two independent rustc builds and two crate tests passed. The script records the exact compilation and GNU ld script. Only reconstructed Rust goes into the linker. No target execution.

Proof of change: The parent comparison had 21/25 identical bytes per writer. The complete ELF VA ranges [0x174c730,0x174c749) and [0x17577e0,0x17577f9) each have a rip-relative LEA ending at offset 18. Place the emitted constant section at the previously established VA 0x454c20. GNU ld resolves R_X86_64_PC32 at offset 14 for each placement. Both full FDEs now match raw, including all eight previously masked bytes. The emitted 16 bytes agree with the target at both computed destinations. Moving the constant to 0x454c21 fails code and destination checks. Separate opcode and final character mutations fail.

Runtime logs: [offline.log](offline.log) contains the raw object comparisons, FDEs, placement controls, tool versions and hashes for both runs.

## Results and limitations

Controller proposal for `node115-evm-rpc-field-identifier-expecting-{174c730,17577e0}` in that order: retain prior candidates and replace sources using linked.bin at offsets 0 and 25, lengths 25, hashes in offline.log, relocations null. Zero new windows. This is conditional on the measured section placement. Original layout generation, the dynamic writer at vtable +24 and whole ELF identity remain open. No gate requested. Next trace the field visitor vtables to enclosing JSON-RPC variants.
