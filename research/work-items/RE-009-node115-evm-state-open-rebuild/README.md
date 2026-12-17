# RE-009: node #115 EVM-state RocksDB open `0x4524660` (clean-room rebuild, partial identity)

- Component ID: `storage`
- Target release and full SHA-256: Linux x86-64 node #115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: none (private source). Public dependency: `rocksdb 0.21.0` (librocksdb-sys `0.11.0+8.1.1`, pinned by `RE-002-node115-vendor-census`).
- Claim status: observation (strings, GOT slots, C setter bodies, select shape, LSDA); inference (Rust source shape in `model/`); unresolved (byte identity: 1,145 B rebuilt vs 1,147 B target).
- Scope included: the FDE `0x4524660..0x4524adb` (1,147 B, `rocks_db_open_evm_state` in `RE-009-node115-storage-db-closure`). Excluded: the guard `0x44699c0` (matched elsewhere), the generic open `0x3d5ed10`, the C wrapper bodies, Arc/Options drop glue.
- Builds on `RE-009-node115-owned-db-open-budget` (arithmetic and immediates) and `RE-009-node115-owned-native-open` (open path).

## Reproduce

```bash
make fde-index   # ignored work/index/node-115-fde.tsv, used for the extent check
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-009-node115-evm-state-open-rebuild/verify.py
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-009-node115-evm-state-open-rebuild/verify.py --rebuild
```

Static mode reads the ELF, `readelf -rW` RELATIVE relocations and `objdump -d`. It never executes the target.
`--rebuild` needs `rustc +1.95.0`, clang/libclang for the librocksdb-sys bindgen step, and the crates
`rocksdb =0.21.0` / `tikv-jemallocator =0.6.0` (fetched from crates.io on first use). No RocksDB C++ is compiled:
`ROCKSDB_LIB_DIR` points at an empty archive and the link ignores unresolved C symbols, because only the
pre-link object (`-C save-temps`) is compared. All output goes under ignored `work/`.

## Observations

- ABI: `rdi` = return slot (0x58 B), `rsi` = home, `dl` = key byte, `rcx`/`r8` = an `Option<u64>` loaded as two qwords by the only direct caller (`0x37befe2..0x37bf000`).
- `home+0x18/+0x20` = BTreeMap root/height. The inline scan compares `movzx` keys with signed `setl/setg` (derived enum `Ord`). A miss panics with `no entry found for key` (`0x7a0590`, 22 B). A hit does `lock inc` on the value pointer (an `Arc`), and `[arc+0x18]`/`[arc+0x20]` later become the path pointer/length for the open.
- The guard `0x44699c0` is a direct `e8` call taking only `home`. After it returns, the Arc lives in a second stack slot (`rsp+0x18`, while the guard-unwind pad drops `rsp+0x20`). That indicates a move after the guard.
- GOT slots resolve (RELATIVE) to C wrappers: `0x64eab28→0x5d34b20` (block-based options create; null → `Could not create RocksDB block based options`, 44 B), `0x64eab30→0x5d35250` (LRU cache create), `0x64eab38→0x5d35ae0` (set_block_cache), `0x64eab40→0x5d34c40` (`mov [rdi+0x58],rsi`, 0x4000), `0x64e6c58→0x5d35660` (options create; null → `Could not create RocksDB options`, 32 B), `0x64e7378→0x5d34c50` (`setne [rdi]`, create_if_missing(true)), `0x64eab48→0x5d34c60` (`mov [rdi+0x4a8],rsi`, 0x8000000), `0x64eab50→0x5d356e0` (block-based table factory), `0x64e4fb8→0x5d35930` / `0x64eab58→0x5d35410` (destroys).
- After create, `[rsp+8]=0` (`BlockBasedOptionsMustOutliveDB.block_cache = None`). The cache becomes an 0x18 B ArcInner (strong 1; weak 1; pointer) and replaces that field, matching rust-rocksdb 0.21 `set_block_cache`. `Options` sits at `rsp+0x28..0x50`: block_based = Some (tag 1; cache), env = None, row_cache = None, then inner.
- Cache arithmetic (`0x4524732..0x452476f`): `flag = disc & 1`, `v = flag ? x<<10 : 0x800`, saturate to `u64::MAX` when `flag && x>>54` or `v>>44`, then `v<<20`. The core-L1 open `0x57c6606..0x57c6631` has the identical sequence with default `0x4000`.
- `DB::open` result: Err when word 0 is `i64::MIN` (`xor eax,eax; cmp rax,[rsp+0x68]; jo`), which panics with the `Result::unwrap` message (43 B). On Ok, 0x50 B are copied to `out` and the Arc is stored at `out+0x50`.
- LSDA (`.gcc_except_table` via the FDE): 15 call sites. Site 12 (`+0x3c8`, 11 B, the guard-pad `Arc::drop_slow` at `0x4524a2d`) lands on the `panic_in_cleanup` pad `+0x3d8`.

## Inference (model/lib.rs.in)

```rust
let dir = { let d = home.dirs[&kind].clone(); home.check_evm(); d };
let mut bbo = BlockBasedOptions::default();
let cache = Cache::new_lru_cache(cache_gb.unwrap_or(2).saturating_mul(1024).saturating_mul(1024 * 1024) as usize);
bbo.set_block_cache(&cache);
bbo.set_block_size(16 * 1024);
let mut opts = Options::default();
opts.create_if_missing(true);
opts.set_write_buffer_size(128 * 1024 * 1024); // C field +0x4a8; setter name not proven
opts.set_block_based_table_factory(&bbo);
let db = DB::open(&opts, dir.as_path()).unwrap();
EvmDb { db, dir }
```

The source default is in GiB, not MiB: `unwrap_or(2)` followed by `saturating_mul(1024)` makes LLVM emit the
target select `select(flag, x<<10, 0x800)` with `flag && overflow`. A MiB default (`map(..).unwrap_or(2048)`) gives a
branch, and constant-folds `0x80000000` into the None arm. By the same rule, the `0x4000` default of the core
opener is `unwrap_or(16)`.

## Rebuild comparison

| Variant | Size | Note |
|---|---|---|
| u8 key, bool+u64 args, MiB default | 1054 B | GOT guard call, folded arithmetic |
| enum key, crate-private guard, `Option<u64>` | 1070-1108 B | key scan and direct guard call match |
| + `unwrap_or(2)` GiB default | 1110 B | arithmetic select matches |
| + block-scoped Arc before the guard (`model/`) | **1145 B** | 263 vs 264 instructions; 105 changed normalized lines, 31 after masking stack-slot offsets |

The remaining differences: (1) stack slot assignment: the target keeps the pre-guard Arc in its own slot
`rsp+0x20` and `BlockBasedOptions` at `rsp+0`, while the model shares the pre-guard slot with the `DB::open`
result (`rsp+0x68`) and shifts the options by 8; (2) in the target, the guard-pad `drop_slow` call is covered by a
`panic_in_cleanup` pad, and in the model it is not (one fewer instruction); (3) two-instruction scheduling in
the select and the placement of the saturate-to-MAX cache block. The following did not change size or
shape: an Arc payload struct instead of `PathBuf`, helper functions in the same or another crate,
`checked_mul` forms, `map_or`, `if let`, tuple and identity moves.

## Unknowns / next step

- The exact construct that keeps the guard-pad drop invoking (a non-nounwind drop) and the separate slot.
  Candidates: a wrapper type around the Arc with its own `Drop`, or the Arc obtained through a generic accessor in another crate.
- The name of the C setter writing `Options+0x4a8` (`write_buffer_size` is an assumption; only the field offset is observed).
- The same model with `unwrap_or(16)`, 32 KiB block size and the core-L1 fields should be tried on `0x57c6530` (2,948 B).

No identity gate is claimed. This is one bounded unit toward the storage identity closure.
