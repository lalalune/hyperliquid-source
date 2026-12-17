# RE-011 #3922 · unexpected JSON token display for RPC RawValue

Component evm-rpc. Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base 8b7dcd206d55391487847ed83253a6631a28d29d. Independent MIT Rust.

## Reproduce

From root with Python 3, Capstone, binutils, rustc 1.95 and locked offline crates. The lock derives from sibling raw-custom (serde_core 1.0.229 is yanked and requires the existing pin). The packet builds raw_unexpected.rs directly without altering the original dependency-free writer crate. Only synthetic Rust probes execute.

```sh
q=research/work-items/RE-011-node115-evm-rpc-field-identifier-expecting-identity/raw-unexpected
python3 "$q/check.py" >work/token.log && cmp work/token.log "$q/offline.log"
tail -1 work/token.log | cmp - "$q/body.json"
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Proof of change: raw-marker classified payloads only. The new Token adapter renders the payload using the same split observed in the complete FDE 0x5c55110..0x5c55225. ELF text VA minus 4096, rodata direct. The invalid-type routine loads this method at 0x5c54bf8 via RELATIVE 0x64ec4f0. Tag 7 writes null, tag 3 tests magnitude against maximum finite and formats a decimal or selects special text. Other tags pass a 24-byte copy to 0x5c4f380. Its table at 0x945134 selects bool, both integers (signed joins unsigned at 0x5c4f551), sequence and map. The foundation windows for 0x5c4f380 and 0x5d0e4c0 support the serde_core and zmij dependency choices. Full tag provenance in sibling raw-marker.

Runtime logs: offline.log includes static FDE hashes, selected core xrefs, disassembly, literal checks and rebuilt probes. No target execution.

## Implementation and comparison

Test results: 18 outputs each across three builds including signed zero, subnormal, max finite and both NaN signs. Patterns extracted from target, decimal digits are regression expectations. Normal release 276 bytes retained as negative. Two independent release ThinLTO links agree. body.json preserves unmodified rebuilt symbol bytes at offset zero, raw differences and nine RIP disp32 positions. 244/277 bytes equal raw, 241/241 outside those fields. Corrupting the float tag fails normalized comparison. Five local literal spans match target bytes. Three GOT slots resolve to the indicated symbol roles in rebuilt code and target VAs via RELATIVE. The 19-byte Display reference adapter is identified by symbol and extent only.

## Results and limitations

No raw match or new registration. Existing shared dependency coverage at 0x5c55110. Callee bytes, dynamic sink, full linking and acceptance gates open. Next connect the typed payload to expected text and nested custom errors.
