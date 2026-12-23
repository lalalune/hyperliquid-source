# RE-007-node115-vaults-identity-batch-9

Clean-room Rust (`rustc 1.95.0`, `#![forbid(unsafe_code)]`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `codegen-units = 4`, zero `crates.io` registry entries) byte-identity match for core `vaults` (`l1/src/vault/mod.rs`) closure FDE **`Vault::modify` (`0x44ad030..0x44ad9d4`, `2,468 B`)** against Linux x86-64 node #115 (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Result

- **FDE:** `0x44ad030..0x44ad9d4` (`2,468 B`, exact `#115` `.eh_frame` extent, `0` extent mismatches)
- **Relocations:** `28` (`112 B`), including verified anchors `UserMap::get` (`0x4716be0`), `BTreeMap::drop` (`0x3935f50`), `10000.0` f64 (`0x459380`), `Map::iter` spot (`0x3c6d1b0`), `BTreeMap::Iter::next` spot (`0x37c4880`), `Map::iter` holdings (`0x3c6d040`), and `BTreeMap::Iter::next` holdings (`0x37c9030`).
- **Non-relocation bytes:** **`2,356 / 2,356` (`100.00%`, `0` diffs)**
- **Negative controls:** **`2,357 / 2,357` rejected** (`2,356` single-bit flips + `1` relocation-shift control)
- **Determinism:** 2× identical rebuilds in fresh empty `CARGO_HOME` with `0` `crates.io` registry entries in `harness/Cargo.lock`.

## Key Structural Finding

The original `Vault::modify` (`0x44ad030`) uses `Map::values()` (`.iter().map(|(_, v)| v)`) with `.all(|b| b[0] == 0)` / `.all(|h| h[1] == 0 && h[3] == 0)` after destructuring `*accounts` post-address check, which produces the exact `sub rsp, 0x128` stack coloring (`[rsp+0x60]` / `[rsp+0xb0]`), both out-of-line `btree_map::Iter::next` calls, and all `3` `or` instructions matching `#115` byte-for-byte.

## Reproduction

```bash
python3 research/work-items/RE-007-node115-vaults-identity-batch-9/verify.py --verify --rebuild
python3 -m unittest tests.test_vaults_identity_batch9_115
```
