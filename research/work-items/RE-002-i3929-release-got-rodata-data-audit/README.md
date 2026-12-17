# RE-002 · Node #115 `.got`, `.got.plt`, `.data`, and `.rodata` Provenance & Slot-Closure Audit

Issue #3929 (Node #115 acceptance audit — Release Requirements #2, #3, and #4: private forks inventory, vendored dependency closure, GOT/PLT/data relocation closure, and `.rodata` embedded source-tree census).
Target: Linux x86-64 hl-node #115, 105,896,032 bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (`artifacts/node/115/hl-node`).

## Bounded question and result

Are 100% of node #115's `.got` and `.got.plt` slots accounted for by dynamic relocations, how is writable `.data` initialized before relocation, and what exact private-fork (`z_forks`), vendored-crate (`z_vendor`), first-party, sysroot, and C++ source trees appear in `.rodata`?

Measured directly from authenticated `artifacts/node/115/hl-node` by [got_rodata_audit.py](got_rodata_audit.py) and preserved in [records.json](records.json):

### 1. 100% `.got` and `.got.plt` slot closure

- **`.got` (`60,672` B = `7,584` 8-byte slots): `7,584 / 7,584` relocated (`0` unrelocated = 100.00%)**
  - `7,319` `R_X86_64_RELATIVE` (targets: `.text` 6,908, `.data` 354, `.rodata` 27, `.bss` 23, `.data.rel.ro` 7)
  - `263` `R_X86_64_GLOB_DAT`
  - `2` `R_X86_64_TPOFF64`: `_ZSt11__once_call`, `_ZSt15__once_callable` (C++ `std::call_once` TLS slots from `libstdc++.so.6`)
- **`.got.plt` (`2,248` B = `281` 8-byte slots): `3` reserved header slots + `278` `R_X86_64_JUMP_SLOT` = `281 / 281` (`0` unaccounted = 100.00%)**

### 2. Writable `.data` (`66,536` bytes)

- **Raw on-disk non-zero bytes:** `2,719 / 66,536` (`4.0865%`) before relocation.
- **Dynamic relocations inside `.data`:** `701` `R_X86_64_RELATIVE` (targets: `.data.rel.ro` 578, `.text` 69, `.rodata` 52, `.data` 2) + `2` `R_X86_64_64` (`0x64fee68` -> `__gxx_personality_v0`, `0x64fee78` -> `_ZTISt9exception`).

### 3. `.rodata` (`7,792,192` bytes) pointer & embedded source-tree census (`859 / 859` = 100% classified)

- **Printable ASCII density:** `3,015,423 / 7,792,192` bytes (`38.6980%`).
- **Incoming `R_X86_64_RELATIVE` pointers into `.rodata`:** `20,407` total (`.data.rel.ro` 20,328, `.data` 52, `.got` 27).
- **Zero `.cargo/registry/` or `.cargo/git/` paths:** proves target #115 itself was built offline from a vendored workspace (`/home/ubuntu/hl/code_Mainnet/z_vendor` + `z_forks`).

| Source tree bucket | Distinct embedded source files | Details |
| --- | ---: | --- |
| `z_vendor` (vendored crates) | 459 | **131** distinct crates (`tokio` 63, `alloy-*`, `axum`, `ark-*`, etc.) vs 27 currently vendored in `src/hl-node` |
| First-party workspace (8 crates) | 180 | `l1` 77, `node` 38, `base` 33, `net_utils` 12, `info_server` 7, `evm_rpc` 6, `db` 5, `global_constants` 2 |
| Rust 1.95.0 sysroot (`/rustc/59807616e...`) | 110 | `library/{core,alloc,std}/...` |
| Native C++ (`rocksdb`) | 51 | `rocksdb/...` and `include/rocksdb/...` |
| Private forks (`z_forks`) | 47 | **8** forks: `hyper-fork` 25, `revm-precompile` 12, `bincode-fork` 4, `reth-rpc-eth-types` 2, `hyper-tls-fork` 1, `reth-chainspec` 1, `reth-ethereum-forks` 1, `reth-rpc-server-types` 1 |
| Rust std deps (`/rust/deps/`) | 12 | `addr2line-0.25.1` (3), `gimli-0.32.3` (3), `rustc-demangle-0.1.27` (3), `miniz_oxide-0.8.9` (2), `hashbrown-0.16.1` (1) |
| Unclassified (`other_paths`) | **0** | 100.00% of all 859 embedded source paths classified |

## Controls and limits

1. Pure-Python parser ([got_rodata_audit.py](got_rodata_audit.py)) authenticates `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) in place without executing the captured binary.
2. **Negative & corruption controls** (`got_rodata_audit.py --self-test` and `tests/test_audit_i8595_got_rodata_data_115.py`): rejects unrelocated `.got` slot, altered `.got` `R_X86_64_TPOFF64` symbols, unaccounted `.got.plt` slot, altered `.data` `R_X86_64_64` count, altered `.rodata` incoming pointer count, and missing first-party crate in `.rodata` (6/6 fail closed).
3. **Limits:** Embedded source-path strings only record files that emit panic/location/assert metadata into `.rodata`; source files with zero panic/debug strings do not appear in `.rodata`. This audit bounds the observed `.rodata` tree without claiming a complete file count of the original private monorepo.

## Offline replay

```bash
p=research/work-items/RE-002-i3929-release-got-rodata-data-audit
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/got_rodata_audit.py" --self-test
python3 -m unittest -v tests/test_audit_i8595_got_rodata_data_115.py
```

Raw replay output is preserved in [offline.log](offline.log).
