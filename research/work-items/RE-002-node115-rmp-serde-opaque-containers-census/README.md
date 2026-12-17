# RE-002: Node #115 `rmp-serde` Opaque-Element & Nested Container Census (Wave 16)

## Summary
- **Target**: Linux x86-64 node #115 (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Attribution**: Strictly dependency-tagged ONLY (`component: "foundation"`, zero first-party credit; unmodified crates.io `rmp = "=0.8.14"` `MIT`, `rmp-serde = "=1.3.0"` `MIT`, `serde = "=1.0.229"` / `serde_core = "=1.0.229"` `MIT OR Apache-2.0`, `serde_json = "=1.0.154"` `MIT OR Apache-2.0`, `indexmap = "=2.7.1"` `Apache-2.0 OR MIT`, `tikv-jemallocator = "=0.6.0"` `MIT/Apache-2.0`)
- **Window prefix**: `node115-rmp-opaq-w16-`
- **Matched windows**: **99** complete `.eh_frame` `.text` FDEs = **+41,464 B** (**+0.04953%** of `.text`, **39,039 / 41,464 B = 94.15%** raw-equal, 0 relaxations, 0 overlaps, 0 first-party `Location` leakage):
  - `vendored-crates:rmp-serde`: **20** FDEs / **21,580 B**
  - `vendored-crates:serde_core`: **79** FDEs / **19,884 B**
- **Direct `.data.rel.ro` `Location`-proven**: **79** FDEs / **35,249 B** (`0` first-party path leakage).
- **Compact storage**: `bodies.bin` = **16,816 B** across **31** deduplicated compiled templates (`SHA-256 fca8a281c0b8348dbe45ef0e13bba26924c58d79e8e7ee2df5d3f59863e66e86`).

## Reproduce & Verify
```bash
sha256sum -c research/work-items/RE-002-node115-rmp-serde-opaque-containers-census/MANIFEST.sha256
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-002-node115-rmp-serde-opaque-containers-census/census.py --verify
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-002-node115-rmp-serde-opaque-containers-census/census.py --verify --rebuild
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_rmp_serde_opaque_containers_census_115 -v
```

Note (2026-12-17): after 7df172994 sharded the registry this guard reads `byte_progress.load_registry()` (8be0f24ea). The 64 rows of RE-002-i3929-vendor-wave3-peer-relocations (recovered in 2835e9faf) place relocations in this packet's own bodies under the same ids (0x233da00..0x233dabd: unlinked c30db9bd...), and the guard counted them as foreign. `repeats_own_window()` skips a peer row only at an extent the registry assigns to this packet under the same id, with any stated target digest equal to the registered one, and either that id naming this packet's compiled body as `unlinked_sha256` (a relocation placement in the same body) or no id and the identical body hash (an identical rebuild). Every other row at these extents still counts.
