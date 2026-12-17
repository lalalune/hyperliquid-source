# RE-001: Node #115 serde_json `serialize_entry<str, i64>` (masked twin of the vaults u64 entry)

- **Component ID**: `vaults` lane (issue #3925); window attributed to `foundation` / `vendored-crates:serde_json`
- **Target**: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Claim status**:
  - **Observation**: the harness of `RE-001-i3925-vaults-json-u64-entry` with its serialized u64/usize values
    changed to i64/isize gives a 396-B `SerializeMap::serialize_entry<str, i64>` body. That body is relocation-qualified
    against the complete `.text` FDE **0x159c8b0**: 0 non-relocation byte differences, 9 relocations (36 B), each relocation
    symbol resolves to one target address, and the `.rodata` literal is byte-equal. Each callee is masked-equal to the rebuilt callee:
    `format_escaped_str_contents` (552 B, 0x159cbe0), `Serializer::serialize_i64` (474 B, 0x1599120, starts with
    `neg`/`cmovs`) and `do_reserve_and_handle` (142 B, 0x14cac50). **1 new window, 396 B.**
  - **Observation**: the i64 rebuild masks equally onto 0x159b710 and 0x2ebf720, but there the value call reaches a 434-B
    u64 writer (0x1599300 / 0x2eac1f0) that does not match the rebuilt 474-B i64 writer. Those two are the u64
    instantiation claimed by the sibling packet, which in turn rejects 0x159c8b0. The callee checks separate the
    instantiations whose own bytes are identical under masking.
  - **Inference**: 0x159c8b0 has one caller (0x1545f4e, inside a foundation window). It is a shared serde_json
    instantiation, so it is registered as `foundation`.
  - **Unresolved**: the vaults identity gate stays open; this packet does not change any vaults window.

## Reproduce

```bash
(cd research/work-items/RE-001-i3925-vaults-json-i64-entry && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-001-i3925-vaults-json-i64-entry/verify.py
python3 -B research/work-items/RE-001-i3925-vaults-json-i64-entry/verify.py --rebuild
python3 -B research/work-items/RE-001-i3925-vaults-json-i64-entry/register.py
python3 -B -m unittest -v tests/test_vaults_i3925_json_i64_entry_115.py
```

`verify.py` runs the sibling packet `verify.py` with this packet constants (claimed and unclaimed hits, harness
name). `--rebuild` needs `cargo +1.95.0`. No captured binary is executed.

## Files

- `harness/` clean-room Rust harness (MIT, same pins as the sibling); `bodies.bin` rebuilt body; `records.json`
  comparison, relocations, destinations, callee checks, negative controls and the unclaimed hits;
  `verify.py`, `register.py`, `offline.log`.
