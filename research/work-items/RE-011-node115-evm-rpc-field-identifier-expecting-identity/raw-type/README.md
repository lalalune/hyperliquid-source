# RE-011 #3922 · typed failures through buffered RPC error data

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Component evm-rpc. Base b212bd010b0df18d0143dbbefc8916daa7128573. Independent MIT Rust.

## Reproduce

From root using rustc 1.95, Python 3, Capstone and GNU binutils. Cargo uses the offline pins inherited from raw-custom and the sibling raw-unexpected library. The packet manifest builds raw_type.rs with these dependencies. Only synthetic rebuilt probes run. The placement ELF is comparison data only.

```sh
d=research/work-items/RE-011-node115-evm-rpc-field-identifier-expecting-identity/raw-type
python3 "$d/check.py" >work/typed.log && cmp work/typed.log "$d/offline.log"
tail -3 work/typed.log | cmp - "$d/bodies.jsonl"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Proof of change: raw-custom returned Other for invalid types and projected syntax as an owned record regardless of depth. The new entry point joins the detailed parser, buffered visitor, expected writer, Token formatter and position recovery. It preserves a direct syntax message until the first decoded marker converts it to custom data. A first probe that classified by leaf failed on a quoted marker containing 1e309. The dependency reports a data error with the original number-out-of-range message at line 1 column 39. This case remains in the sweep.

Runtime logs: offline.log includes full selected ELF FDE disassembly and two caller xrefs. Text VA minus 4096, rodata direct. At 0x17008ca slot 0x64e0900 selects 0x5c54bd0. The earlier 0x17007c0 call resolves separately to 0x5c56b60. The invalid-type function copies 24 bytes, pairs them with the 0x5c55110 formatter, then supplies the expected object through 0x5c57950. Its +24 slot at 0x640bca8 resolves to 0x1740000 (see raw-expected for caller vtable provenance). The 30-byte template at 0x44f07a joins both fields. Call 0x5c54c24 reaches 0x5c54e00 then 0x5c54e68 invokes 0x5c53f00. The +24 line test at 0x173ed67 guards position repair. See raw-marker and raw-custom for earlier consumer and suffix traces.

## Implementation and comparison

Test results: each debug and two fresh release builds checked 77,490 buffered failures against serde_json 1.0.154, with 96 syntax/EOF and 77,394 data outcomes. Both map and sequence bodies, three whitespace prefixes, zero through four string conversions, damaged tokens, integer overflow and four decimal stems over exponents -330 through 310. Full text, coordinates and data category checked. Also valid boolean data and unrelated visitor rejection. The dependency comparator corroborates inferred behavior. No target runtime oracle.

initial.log and initial.diff retain the 87-byte specialized caller before sharing the arguments converter across marker paths. GNU ld links compiler sections with no relaxation. The second link adjusts GOT base by measured slot distance. Moving the slot changes the caller. Corrupted code and pattern fail equality. Pattern prefix matches all 30 bytes. Two builds yield identical bodies.jsonl rows, offset zero per symbol, no masks. The 94-byte caller (relocations +43 Token GOT, +63 adapter, +75 pattern, +85 converter) and 16-byte adapter match completely at observed placements. The converter measures 145 vs 134 bytes and fails. The dynamic Token slot refers to the sibling implementation, with runtime resolution untested. No dependency identity follows from matching a call displacement.

## Results and limitations

Existing foundation entries cover these addresses. No new registration or gate proposed. Allocation, actual vtable construction, whole program linkage and RPC routing remain open. Next compare the allocation shim and formatter calls inside the 0x5c54e00 conversion with ThinLTO.
