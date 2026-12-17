# RE-002-i3929-zforks-byte-matches-wave6

Independent pure-`std` `rustc +1.95.0` ThinLTO byte-matching of `z_forks/reth-ethereum-forks` `ChainHardforks::insert` (`0x5bd51a0..0x5bd5668`, `1,224 B`, closing **`reth-ethereum-forks` to `1/1 = 100%` Location-FDE byte-matched**) plus companion `alloc::collections::btree::search` specialization (`0x35bdb30..0x35bdc20`, `240 B`), for GitHub Issue `#3929` (`RR-02`).

- **Target artifact:** `artifacts/node/115/hl-node` (105,896,032 B, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Attribution:** Dependency-tagged (`"dependency": "vendored-crates"` / `"rust-alloc"`) in `research/byte-windows/zforks-wave6.json`; **zero first-party component credit or acceptance gates changed**.
- **Supply-chain purity:** **0** external `crates.io` dependencies (`ef_core.rs` + `ef_main.rs` compile with pure `std` + `core::arch::x86_64::_subborrow_u64` + `#[global_allocator]` jemalloc ABI wrapper). MIT licensed.

## Matched `#115` FDEs (`2/2` = `1,464 B`, `1,388/1,388` Non-Relocation Bytes Equal)

| Window ID | Crate / Fork | Target Location | `#115` FDE Span | Bytes | Non-Reloc Equal | Relocs | Closure Impact |
| --- | --- | --- | --- | ---: | ---: | ---: | --- |
| `node115-zforks-w6-5bd51a0` | `z_forks/reth-ethereum-forks` (`vendored-crates`) | `src/hardforks/mod.rs:150:20` | `0x5bd51a0..0x5bd5668` | `1,224` | `1,152/1,152` | `18` | **`0/1 -> 1/1 (100%!)` matched** (+ live-emulated) |
| `node115-zforks-w6-35bdb30` | `alloc::collections::btree::search` (`rust-alloc`) | `btree::search::<&str, ForkCondition>` | `0x35bdb30..0x35bdc20` | `240` | `236/236` | `1` | Unregistered `rust-alloc` FDE |

## Key Binary Findings Proved by Exact Compilation

- All 297 instructions of `0x5bd51a0..0x5bd5668` match `1,152/1,152` non-relocation bytes (`0` diffs) with:
  1. `#[derive(PartialOrd, Ord)]` on 56-byte `ForkCondition` (`Block(u64)`, `TTD { activation_block_number, fork_block: Option<u64>, total_difficulty: U256 }`, `Timestamp(u64)`, `Never`);
  2. 4-limb `_subborrow_u64` `U256::cmp` checking `acc == 0` before `borrow != 0`;
  3. 25-variant `EthereumHardfork` (`Frontier..Amsterdam`) with `Vec<(Box<dyn Hardfork>, ForkCondition)>` + `BTreeMap<&'static str, ForkCondition>`;
  4. Cross-crate `RawVec::grow_one` resolved via GOT slot `0x64ec248 -> 0x5bd3480`.
- Companion probe verification also independently reproduced all 8 already-registered neighboring `BTreeMap<&str, ForkCondition>` FDEs (`0x5bc3e50`..`0x5bd4ea0`).

## Reproduce

```sh
python3 research/work-items/RE-002-i3929-zforks-byte-matches-wave6/verify.py
python3 research/work-items/RE-002-i3929-zforks-byte-matches-wave6/verify.py --static
python3 -m unittest -v tests/test_zforks_byte_matches_wave6_115.py
```
