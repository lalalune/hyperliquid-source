# RE-009: Node #115 `abci` Struct & Primitive `u64` MessagePack Serializers (Wave 3)

- **Issue:** `#3923` (`abci`, Stream S3)
- **Target binary:** Linux x86-64 Node `#115` (`artifacts/node/115/hl-node`), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Toolchain:** `rustc 1.95.0 --edition=2021 --target=x86_64-unknown-linux-gnu --crate-type=lib -C opt-level=3 -C overflow-checks=true -C codegen-units=1` (zero external Cargo dependencies, `#![forbid(unsafe_code)]`, deterministic double-build verified)

## Scope & Results

Reconstructs **27 previously uncompared first-party `abci` `.text` FDEs (`11,035 B`)** across 6 exact `rmp_serde` serializer families with **0 non-relocation byte differences** and **0 overlaps** against the sharded `research/byte-windows/*.json` registry:

| Family | FDE size | Copies | Total B | Relocs/FDE | Semantics |
|---|---:|---:|---:|---:|---|
| `tracker_empty_s104` | 585 B | 4 | 2,340 B | 11 | 3-field tracker (`name: String`, `hsc: []`, `i: L1Map` stride `0x68`) |
| `tracker_empty_s48` | 600 B | 4 | 2,400 B | 11 | 3-field tracker (`name: String`, `hsc: []`, `i: L1Map` stride `0x30`) |
| `tracker_with_hsc_s80` | 636 B | 4 | 2,544 B | 11 | 3-field tracker (`name: String`, `hsc: ref`, `i: L1Map` stride `0x50`) |
| `quorum_wrap_546` | 546 B | 4 | 2,184 B | 18 | 6-field quorum wrapper (`tracker`, `qrs`, `highest_quorum_height`, `htm`, `adu`, trailing) |
| `prim_u64_len{3,12,20,22}` | 145 B | 9 | 1,305 B | 3 | Primitive `u64` field serializers (`pma`, `pmu`, `pmv`, `aci` ×2, `system_nonce` ×2, `total_fees_collected`, `post_only_until_height`) |
| `const0_u64_len3` | 131 B | 2 | 262 B | 3 | Constant-0 `u64` field serializers (`aux` ×2) |

## Reproduce

```bash
python3 -O research/work-items/RE-009-i3923-abci-struct-and-prim-serializers-wave3/verify.py --verify --rebuild
python3 -O -m unittest tests.test_abci_i3923_struct_and_prim_serializers_wave3_115 -v
(cd research/work-items/RE-009-i3923-abci-struct-and-prim-serializers-wave3 && sha256sum -c MANIFEST.sha256)
```
