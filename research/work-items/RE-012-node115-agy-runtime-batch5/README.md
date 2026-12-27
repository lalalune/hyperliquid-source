# RE-012 Node #115 `node-runtime` Batch 5: Profiled Read & PeerRules IPv4 Lookup Twins (`0x2a50930`, `0x4d56a00`, `0x4d566f0`)

Target: Linux x86-64 Node #115 (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Matched Complete `.eh_frame` FDEs (+4,405 B, 0 non-relocation diffs, 77 bound ELF relocations)

| FDE Range | Bytes | Relocs | Fixed Equal | CFI / LSDA / Aug | Semantic Summary |
| --- | ---: | ---: | ---: | --- | --- |
| `0x2a50930..0x2a51457` | 2,855 | 55 | 2,635 / 2,635 | equal / equal / equal | Profiled `RwLock` read scope closure (`compute_read_10`) looking up clearinghouse account (`0x446af70`) and scaling `raw as f64 / 1_000_000.0` with `ActionError` drop (`0x29ec3c0`) |
| `0x4d56a00..0x4d56d0d` | 781 | 11 | 737 / 737 | equal / equal / equal | `PeerRules` IPv4 allow lookup in `L1Map<Ipv4Addr, RuleVal>` (`VecDeque::binary_search_by` `0x57f6b50` / inline `BTreeMap`) with private->public `LazyLock` (`0x64fdf90`) translation fallback |
| `0x4d566f0..0x4d569f1` | 769 | 11 | 725 / 725 | equal / equal / equal | `PeerRules` IPv4 block lookup in `L1Map<Ipv4Addr, RuleVal>` (inverted allow lookup with `get_or_insert` fallback) |

## Build & Verification

- Dependencies: 100% repo-vendored (`src/net-utils/vendor/parking_lot-0.12.3` + transitive crates; zero Cargo deps for `ips.rs`), zero `registry+` entries in `harness/deps/Cargo.lock`, verified with empty `CARGO_HOME`.
- Replay: `python3 -B research/work-items/RE-012-node115-agy-runtime-batch5/verify.py`
- Deterministic rebuild + controls: `CARGO_HOME=/tmp/empty-cargo-home python3 -B research/work-items/RE-012-node115-agy-runtime-batch5/verify.py --rebuild --controls`
  (compiler hashes in symbol names depend on the folder of the build and are not compared)
- Pure-stdlib unit test: `python3 -B -m unittest tests.test_agy_runtime_batch5_115 -v`
