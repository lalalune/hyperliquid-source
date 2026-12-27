# RE-012 Node #115 `node-runtime` Batch 4: Profiled `RwLock` Read Closures (`0x4fc1c60`, `0x4fc2f30`, `0x4fc3490`)

Target: Linux x86-64 Node #115 (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Matched Complete `.eh_frame` FDEs (+5,456 B, 0 non-relocation diffs, 129 bound ELF relocations)

| FDE Range | Bytes | Relocs | Raw Equal | Fixed Equal | CFI / LSDA / Aug | Semantic Summary |
| --- | ---: | ---: | ---: | ---: | --- | --- |
| `0x4fc1c60..0x4fc2328` | 1,736 | 46 | exact outside relocs | 1,552 / 1,552 | equal / equal / equal | Profiled `RwLock` read performing `Map<Address, Ipv4Addr>::get` (`VecDeque` binary search or out-of-line `BTreeMap::search_tree` `0x4d38140`) returning `Option<Ipv4Addr>` |
| `0x4fc2f30..0x4fc348d` | 1,373 | 36 | exact outside relocs | 1,229 / 1,229 | equal / equal / equal | Counted profiled `RwLock` read (`CLock`, `sampler::finish` at `0x4770c90`) executing a `rayon_core::ThreadPool::install` read of a `bool` flag at `(*record)+0xb9a` |
| `0x4fc3490..0x4fc3dbb` | 2,347 | 47 | exact outside relocs | 2,159 / 2,159 | equal / equal / equal | Counted profiled `RwLock` read (`CLock`, `sampler::finish` at `0x4770c90`) executing a `rayon_core::ThreadPool::install` conditional `0x80`-byte snapshot fetch (`0x5484670`) with out-of-line `Option<BigSnap>` drop (`0x4f35280`) |

## Build & Verification

- Dependencies: 100% repo-vendored (`src/net-utils/vendor/parking_lot-0.12.3` and `src/net-utils/vendor/rayon-core-1.12.1` + transitive crates), zero `registry+` entries in `harness/deps/Cargo.lock`, verified with empty `CARGO_HOME`.
- Replay: `python3 -B research/work-items/RE-012-node115-agy-runtime-batch4/verify.py`
- Deterministic rebuild + controls: `CARGO_HOME=/tmp/empty-cargo-home python3 -B research/work-items/RE-012-node115-agy-runtime-batch4/verify.py --rebuild --controls`
  (compiler hashes in symbol names depend on the folder of the build and are not compared)
- Pure-stdlib unit test: `python3 -B -m unittest tests.test_agy_runtime_batch4_115 -v`
