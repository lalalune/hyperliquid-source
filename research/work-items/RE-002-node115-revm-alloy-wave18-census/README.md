# RE-002: Node #115 `revm 41.0.0` / `alloy-trie 0.9.5` / `alloy-consensus` / Precompile Census (Wave 18 Part 2)

## Summary
- **Target**: Linux x86-64 node #115 (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Attribution**: Strictly dependency-tagged ONLY (`component: "evm"`, zero first-party credit; unmodified crates.io `revm 41.0.0`, `alloy-trie 0.9.5`, `alloy-consensus 1.7.3`, `alloy-rlp 0.3.17`, `alloy-primitives 1.5.2`, `nybbles 0.4.8`, `ruint 1.18.0`, `keccak-asm 0.1.6`, `tikv-jemallocator 0.6.0`, full SPDX list in `licenses.json`)
- **Window prefix**: `node115-revm-w18-`
- **Matched windows**: **767** complete `.eh_frame` `.text` FDEs = **+85,390 B** (**+0.10199%** of `.text`, **80,432 / 85,390 B = 94.19%** raw-equal, 0 relaxations, 0 overlaps, 0 first-party `Location` leakage):
  - `vendored-crates:revm-interpreter`: **255** FDEs / **24,061 B**
  - `vendored-crates:bytes`: **198** FDEs / **19,018 B**
  - `rust-alloc`: **125** FDEs / **15,719 B**
  - `vendored-crates:serde_core`: **83** FDEs / **9,010 B**
  - `rust-core`: **30** FDEs / **7,407 B**
  - `rust-std`: **32** FDEs / **2,404 B**
  - `vendored-crates:alloy-primitives`: **13** FDEs / **2,001 B**
  - `vendored-crates:serde_json`: **6** FDEs / **1,896 B**
  - `vendored-crates:revm-precompile`: **12** FDEs / **1,752 B**
  - `vendored-crates:hashbrown`: **3** FDEs / **1,081 B**
  - `vendored-crates:ruint`: **6** FDEs / **561 B**
  - `native-libraries`: **4** FDEs / **480 B**
- **Direct `.data.rel.ro` `Location`-proven**: **64** FDEs / **8,336 B** (`0` first-party path leakage).
- **Compact storage**: `bodies.bin` = **18,384 B** across **156** deduplicated compiled templates (`SHA-256 ab486b934ef5b1bc1f51a0f11e826719f323fe80312e0e5305957f6bad960d7d`).

## Reproduce & Verify
```bash
sha256sum -c research/work-items/RE-002-node115-revm-alloy-wave18-census/MANIFEST.sha256
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-002-node115-revm-alloy-wave18-census/census.py --verify
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-002-node115-revm-alloy-wave18-census/census.py --verify --rebuild
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_revm_alloy_wave18_census_115 -v
```

Note (2026-12-17): after 7df172994 sharded the registry this guard reads `byte_progress.load_registry()` (8be0f24ea). The 32 rows of RE-002-i3929-wave20-sysroot-peer-relocations (962b2cb3e) place relocations in this packet's own bodies under the same ids (0x1427730..0x1427782: unlinked 440b7d97..., 62 -> 74 raw-equal bytes), and the guard counted them as foreign. `repeats_own_window()` skips a peer row only at an extent the registry assigns to this packet under the same id, with any stated target digest equal to the registered one, and either that id naming this packet's compiled body as `unlinked_sha256` (a relocation placement in the same body) or no id and the identical body hash (an identical rebuild). Every other row at these extents still counts.

## RE-002 #3929 · archived decoder references

The original Wave 18 pass above predates the RE-005 reuse audit.
At `0d23d4e2f7` its frozen `first-decoder-record.json` blocked both the
disjointness check and the complete ELF replay. That snapshot is the
RE-010 decoder comparison from `a39a24faf90ceb1e2a60eca98df4c661724e9c31`,
preserved by `6fb624844a`. Its rows store a source index. The old check
looked for a digest on each row and counted three references to source
1296 as competing claims.

The [offline replay](decoder-replay.log) binds those references to the
85-byte `serde_core::de::Visitor::visit_byte_buf` template. The original
1,452,405 bytes of the decoder pack survive as the exact prefix of the
current pack. Its slice at 1,310,971 equals the Wave 18 slice at 7,108.
The four 32-bit fields at offsets 23, 42, 73 and 81 have matching kinds
and addends. The three live records retain the original candidates.

| #115 FDE, end exclusive | Wave 18 row | Placement row | Direct call at +22 |
| --- | ---: | ---: | --- |
| `0x295fe20..0x295fe75` | 277 | 385 | `0x299d7f0` |
| `0x45b5be0..0x45b5c35` | 549 | 751 | `0x468bc30` |
| `0x5334ba0..0x5334bf5` | 663 | 873 | `0x53541d0` |

Each original comparison has 70/85 raw and 69/69 unmasked equal bytes.
Each vendor placement has 82/85 raw and 81/81 unmasked equal bytes.
The operand at +23 remains zero in each placed body. Its decoded
fallthrough in the log is a placeholder. Different direct destinations
leave callee identity open. The other operands resolve to the same slot
at `0x64df4a0` twice and the unwind PLT entry at `0x63f0a50`.
These references establish no extra coverage or first-party ownership.

The guard resolves source 1296 only for that exact path and snapshot hash.
It checks the historical prefix, both source slices, relocation fields,
registry file pins, prior and current owners, evidence pointers and
placement record. Unproven rows stay occupied. Run the original
`--verify` and unittest commands above to repeat. The comparison needs
no Git history. To independently reproduce the historic prefix check
with history available, compare these two SHA-256 outputs.

```sh
p=research/work-items/RE-010-alt-action-deserializers
git show a39a24faf90ceb1e2a60eca98df4c661724e9c31:"$p/bodies.bin" | sha256sum
head -c 1452405 "$p/bodies.bin" | sha256sum
```

## Name correction: 0x432d5c0 is `smod`

`census.json` names the source symbol `arithmetic::sdiv` for both `0x432d530` and `0x432d5c0`. The two wrappers are
equal before linking, so the matcher gave both the first name. `0x432d5c0` fills the SMOD slot (`0x07`) and calls
`i256_mod` at `0x4331cd0`, so it is `smod`. The registry label is corrected. The census row keeps the symbol of the
body that was compared. Evidence: `RE-011-node115-opcode-tables`.
