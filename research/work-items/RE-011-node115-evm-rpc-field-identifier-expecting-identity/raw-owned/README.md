# RE-011 #3922 · allocation and formatting in buffered error conversion

evm-rpc, Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source and reference base 3e7a4628baf8d1d9f227c7d9e7efe135685761f7. MIT replay. For historical replay use this base's src tree and sibling packets with this folder.

## Reproduce

From repository root, offline Cargo cache as pinned in raw-type/Cargo.lock, Capstone and GNU binutils. Versions in offline.log. Only newly built Rust probes run.

```sh
d=research/work-items/RE-011-node115-evm-rpc-field-identifier-expecting-identity/raw-owned
python3 "$d/check.py" >work/check-owned && cmp work/check-owned "$d/offline.log"
tail -2 work/check-owned | cmp - "$d/bodies.jsonl"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Proof of change: raw-type/offline.log retained the 145-byte release converter with separate allocator shim check and alignment argument. ThinLTO on the same buffered probe yields a 134-byte owned symbol and a separate 134-byte serde_json custom symbol. Both call malloc directly for nonempty literal text and use pointer 1 for empty text. The dynamic arm formats arguments instead. The error constructor gets a stack String on both paths.

Runtime logs: offline.log shows the direct call at ELF VA 0x5c54c24, entire 0x5c54e00..0x5c54e86 FDE and relocation rows. Text offset equals VA minus 4096. Target slots in order resolve to 0x141e3a0, 0x6355830, memcpy@GLIBC_2.14, 0x5c53f00 and 0x141e264. Only memcpy has a verified external name. Other roles inferred from operand flow and Rust relocations. Callee FDEs checked with entry excerpts only.

## Implementation and comparison

Test results: two fresh release ThinLTO builds each passed the raw-type 77,490 buffered rejection sweep. Both complete compiler sections reproducible. An initial extraction missed the dependency's unlikely section and could reuse a stale dump. Discarded that run and required separate fresh outputs and exact symbol table section names. For each candidate 119/134 bytes equal raw and 114/114 equal outside five four-byte GOTPCREL operands at +33,+49,+72,+106,+130. Each retained byte individually corrupted and rejected. bodies.jsonl gives unlinked compiler hex, section offset zero, raw differences, source file or package checksum and target slots. The two constructors have different relocation symbols even though the object bytes agree.

## Results and limitations

Existing foundation entry node115-rmp-json-w13-5c54e00 covers this shared function. No additional count or gate. Allocation implementation, dynamic linking, failure behavior and constructor identity remain open. Next trace replacement of the zero-line record at 0x173ed60.
