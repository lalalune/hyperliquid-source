# RE-001 · Node #115 `bridge` Validator Stake Quorum Engine — Clean-Room `rustc 1.95.0` Exact Byte Reconstruction (+1,789 B -> 100% Raw-Equal)

- **Issue**: `#3917` (`bridge`, `l1/src/bridge2.rs`)
- **Target**: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Toolchain**: `rustc 1.95.0` (`--edition=2021 --crate-type=bin -C opt-level=3 -C overflow-checks=yes -C codegen-units=1 --emit=obj`), `#![forbid(unsafe_code)]`, zero external crate dependencies, deterministic double-build.
- **Execution boundary**: Static ELF comparison and clean-room Rust compilation only. No captured binary executed. Zero byte transplantation.
- **Gate status**: Reconstructs **4** previously unmatched, strictly non-overlapping first-party `bridge` validator-quorum FDEs (**+1,789 B**, `0` non-relocation diffs) and resolves all **16/16** relocations with zero native-displacement peeking to **1,789/1,789 B (100.00% raw-equal)**. `identity` gate remains `false`.

## Reconstructed First-Party FDEs (4/4 Newly Matched, 100% Raw-Equal)

| Window ID | `.text` VA Range | Size | Unlinked Raw-Eq | Non-Reloc Diffs | Placed Relocs | Placed Raw-Eq | Independent Derivation Basis |
| --- | --- | ---: | ---: | ---: | ---: | ---: | --- |
| `node115-fp-i3917-bridge-has-quorum-u128-422e0f0` | `0x422e0f0..0x422e273` | 387 B | 380 B | 0 | 2 `PLT32` | **387 / 387 B** | `sum_votes` (`0x4351520`, this packet) + `node115-w20-sysroot-mono-37cb190` (`0x37cb190`, `research/byte-windows.json`) |
| `node115-fp-i3917-bridge-sum-votes-4351520` | `0x4351520..0x43516c2` | 418 B | 403 B | 0 | 3 `PLT32` + 1 `GOTPCREL` | **418 / 418 B** | `node115-rsc-37c9490` (`0x37c9490` ×2, `research/byte-windows.json`) + `memcmp@got` (`0x64dfb50`, `.rela.dyn`/`.dynsym`) + `vd_bsearch` (`0x455abb0`, this packet) |
| `node115-fp-i3917-bridge-vd-bsearch-455abb0` | `0x455abb0..0x455ad9c` | 492 B | 472 B | 0 | 5 `GOTPCREL` | **492 / 492 B** | `memcmp@got` (`0x64dfb50` ×5, `.rela.dyn`/`.dynsym`) |
| `node115-fp-i3917-bridge-vd-bsearch-57f5ee0` | `0x57f5ee0..0x57f60cc` | 492 B | 477 B | 0 | 5 `GOTPCREL` | **492 / 492 B** | `memcmp@got` (`0x64dfb50` ×5, `.rela.dyn`/`.dynsym`) |
| **Total** | | **1,789 B** | **1,732 B** | **0** | **16** | **1,789 / 1,789 B** | **4/4 100.00% raw-equal, 0 overlap** |

## Semantics Verified Against Node #115

- `has_quorum_u128` (`0x422e0f0`): sums all validator stakes with checked `u64` addition (overflow returns `false`), reads `voted_stake: Option<u64>` from `sum_votes`, and returns `2u128 * u128::from(total) < 3u128 * u128::from(voted)`.
- `sum_votes` (`0x4351520`): iterates voting validator keys (`[u8; 32]`), looks up each key in Hyperliquid's niche-tagged hybrid map `enum HlMap<K, V> { Small(VecDeque<(K, V)>), BTree(BTreeMap<K, V>) }` (`Small` via `vd_bsearch`, `BTree` via `BTreeMap::get`), and accumulates stake via `try_fold(0u64, u64::checked_add)`.
- `vd_bsearch` (`0x455abb0`, `0x57f5ee0`): `VecDeque::binary_search_by_key(&key, |(k, _)| k)` over 40-byte `([u8; 32], u64)` entries.

## Negative Controls & Cross-Host Determinism

- **Deterministic double-build (`--double-build`)**: compiles `bridge_quorum.rs` twice with `rustc 1.95.0` (0 warnings) and verifies identical object bytes and exact match against `unlinked.bin`.
- **Reversibility (4/4)**: restoring all 16 placed 4-byte fields recovers exact `unlinked.bin` compiler bytes.
- **+8 displacement shift (16/16)**: shifting any placed destination by `+8` fails raw equality.
- **1-bit body flip (4/4)**: flipping byte 0 of any placed body fails raw equality.
- **Cross-host & `-O` safety**: zero runtime version strings in `comparison.json`; all checks raise `RuntimeError` under `python3 -O`.

## Reproduce & Verify

```bash
(cd research/work-items/RE-001-i3917-bridge-quorum-engine-115 && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -O research/work-items/RE-001-i3917-bridge-quorum-engine-115/verify.py --check
PYTHONDONTWRITEBYTECODE=1 python3 -O research/work-items/RE-001-i3917-bridge-quorum-engine-115/verify.py --double-build
PYTHONDONTWRITEBYTECODE=1 python3 -O -m unittest -v tests/test_bridge_i3917_quorum_engine_115.py
```
