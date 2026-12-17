# RE-011 #3922 · Buffered map error conversion

Component evm-rpc. Static Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base ecd82e08251aa732c51c72c6913a2babfc8b572b. Independent MIT Rust.

## Reproduce

From root with rustc 1.95.0, Capstone 5.0.7, GNU binutils 2.42 and the offline Cargo cache used by raw-type. Same locked serde_core, serde_json and sibling unexpected3922 as raw-type. Only rebuilt Rust probes run.

```sh
d=research/work-items/RE-011-node115-evm-rpc-field-identifier-expecting-identity/raw-buffer
python3 "$d/check.py" >work/buffer.log && cmp work/buffer.log "$d/offline.log"
tail -2 work/buffer.log | head -1 | cmp - "$d/body.jsonl"
tail -1 work/buffer.log | cmp - "$d/compiler.hex"
python3 "$d/../raw-type/check.py" >work/inner.log && tail -3 work/inner.log | cmp - "$d/inner.jsonl"
cargo test --offline --locked --manifest-path src/node115-evm-rpc-field-identifier-expecting/Cargo.toml -q
python3 -m unittest discover -s tests -p test_evm_rpc_field_identifier_expecting_identity_115.py
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Proof of change: raw_type::decode exposes the JSON reader category. raw_buffer::decode_buffered now applies the outer conversion on the map visitor parse callback before leftover checking. Only the inner conversion's visibility changes in raw_type.rs. The new caller uses the same body, nested collection and marker dispatch. Unsupported diagnostics still pass through.

Runtime logs: offline.log contains FDE bounds, hashes, raw instructions and relocation rows. ELF text offsets equal VA minus 4096. At 0x16b5205 the visitor calls 0x1700d90. Equality to 0x8000000000000005 selects the pointer at stack +80 and 0x16b521a calls 0x1742270. The returned pointer is stored at +8 beside the sentinel. See data-map for remaining-count handling. Nonzero line at +24 selects the format at 0x449418 and column at +32. Both branches reach the owned constructor via 0x64e14f0. The zero tag store and 40-byte allocation corroborate a custom error. Text and record release calls follow construction. Data classification inferred from the tag, corroborated by serde_json 1.0.154 Error::custom on the original parser error.

## Implementation and comparison

Test results: two clean release builds each passed 4,288 comparisons. Twelve fixed inputs plus two families of 128 ASCII mutations, four nesting depths, one or two pairs and two body shapes including an array. Each checks both interfaces. 1,024 syntax/EOF errors became custom data errors, 3,264 retained data category. Text and positions agree, including the byte column within a split UTF-8 character. A successful boolean with a second pair instead gives Trailing(2). Three target jump-table messages with prefix coordinates from raw-literals are checked independently. Corrupt stack offset, branch direction, branch destination and message controls rejected.

The first implementation added the caller to raw_type.rs and displaced the inner comparison's string section. The raw-type pattern assertion failed. Separating the outer caller restored both placed matches. inner.jsonl retains the fresh debug and two release replay's final comparison rows (77,490 cases per build). The prior 145 vs 134 byte converter discrepancy in that build remains. See raw-owned for ThinLTO.

## Results and limitations

compiler.hex gives the new complete unlinked buffered_error section at offset zero. 487 vs 403 bytes, different error representation and drop paths. No masks, placement, new registration or gate. No IO arm, unwind or allocator equivalence. Next trace the buffered failure word from 0x16fd3dc back into the enclosing error-body visitor.
