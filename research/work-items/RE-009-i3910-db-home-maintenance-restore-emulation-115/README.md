# RE-009 #3910: Offline `#115` Emulation & Parity Closure for `db_home` Maintenance, Two-Mode EVM Restore & `LtHashes` Sidecar Loader

- **Component**: `storage` (`src/node115-db` + `src/node115-db/checkpoint-hash`, task `RE-009`, issue `#3910`)
- **Target binary**: Linux x86-64 node `#115`, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (authenticated before reading; never executed).
- **Method**: Full end-to-end offline x86-64 machine-code emulation of three `#115` `db_home` / checkpoint-hash entry points (`0x38c51f0`, `0x44681e0`, `0x422e730`) and 22 native companion FDEs (`25` exact `.eh_frame` FDEs total) via `tools/x86_115.py`, differentially cross-checked across `53` deterministic vectors against:
  - `src/node115-db/src/db_home/{maintenance.rs,retention.rs,restore.rs}` and `src/node115-db/rocksdb-checkpoint/retry.rs` in `src/node115-db/tests/db_home_maintenance_restore_emulation_115.rs` (`#![forbid(unsafe_code)]`), and
  - `src/node115-db/checkpoint-hash/cache.rs` (`read_sidecar`, `decode`, `encode`, `load_or_rebuild`) in `src/node115-db/checkpoint-hash/tests/lt_hashes_emulation_115.rs` (`#![forbid(unsafe_code)]`).
- **Prior static packets**: Complements [`RE-009-i3910-checkpoint-prune`](../RE-009-i3910-checkpoint-prune/README.md), [`RE-009-node115-restore-mode1-admission`](../RE-009-node115-restore-mode1-admission/README.md), and [`RE-009-node115-checkpoint-hash-cache`](../RE-009-node115-checkpoint-hash-cache/README.md) with live offline machine-code execution, poison-independence, and semantic ELF + Rust mutation testing. Stays 100% clear of `src/node115-db/archive-block/`. No completion gate is flipped.

## Scope & Exact `.eh_frame` FDE Ranges

All 25 anchored FDEs are verified as exact half-open `[start, end)` extents against both `tools/x86_115.py`'s `.eh_frame` parser and GNU `readelf -wf`:

| Role | FDE Range | Size (B) | Coverage (insns) | Notes |
| --- | --- | ---: | ---: | --- |
| `maint_prune_checkpoints` | `[0x38c51f0, 0x38c56e4)` | 1,268 | 216 / 264 | 100% reachable (excludes 2 align NOPs, dead `IntoIter` remainder loop `0x38c5579..0x38c55aa`, unwind pads `>= 0x38c5668`) |
| `restore_evm_checkpoint` | `[0x44681e0, 0x4468b62)` | 2,434 | 393 / 513 | 100% reachable (excludes unreachable `String::fmt` Err panic `0x4468817..0x446883c`, 4 post-noreturn `jmp ud2`/`ud2`, unwind pads `>= 0x44689b5`) |
| `read_from_file_lt_hashes` | `[0x422e730, 0x422eab5)` | 901 | 176 / 194 | 100% reachable (excludes align NOP `0x422e85f`, unwind pads `>= 0x422ea79`) |
| `insert_sort_desc` | `[0x436cb90, 0x436cc42)` | 178 | 42 / 44 | Native `#115` insertion sort (`2 <= len <= 20`, descending `+0x18`) |
| `collect_skip_paths` | `[0x3d5dab0, 0x3d5dc96)` | 486 | 80 / 131 | Native `#115` in-place `skip(keep).map(...).collect()` |
| `collect_skip_inner` | `[0x37c1330, 0x37c1473)` | 323 | 92 / 97 | Native `#115` prefix-drop + 32B->24B compaction loop |
| `checkpoint_complete_marker_path` | `[0x1696b90, 0x1696d23)` | 403 | 66 / 96 | Native `#115` `"{dir}/CHECKPOINT_COMPLETE_{SHARD}"` formatter |
| `expand_tilde_1500c10` | `[0x1500c10, 0x1500d1a)` | 266 | 65 / 68 | Native `#115` `~/` -> `STATIC_CONFIG.cham_dir` expander |
| `limited_display_41ca900` | `[0x41ca900, 0x41ca978)` | 120 | 28 / 28 | Native `#115` 10,000-byte truncation with `.rodata 0x7c7014` `"[...]"` |
| 16 display & error-builder companions | see `EXACT_FDES` in `verify.py` | 1,114 | native | Executed natively via `0x141e3a0` / direct `E8` calls |

- **Static anchor checks**: `35/35` `R_X86_64_RELATIVE` GOT/table slots, `1/1` `R_X86_64_GLOB_DAT` (`0x64df508` `memcpy`), `21/21` `.rodata` compact format templates/literals, `9/9` `.data.rel.ro` `Location` records (`db/src/db_home.rs:{286:44, 291:13, 291:88, 302:21, 302:106, 309:29, 310:34, 317:27}` and `base/src/fu.rs:256:23`), and exact `.text` caller scans for all 3 targets.
- **Excluded**: Unwind landing pads (`_Unwind_Resume@plt`), OS syscalls behind ABI boundaries (`is_dir`, `is_file`, `create_dir_all`, `cp -al`, `touch`, `copy_file`, `fs::read`, `fs::read_to_string`, `serde_json`/`rmp_serde` inner parsers), and live binary execution.

## Emulated Semantics Verified (53 Vectors: 15 Maintenance, 16 Restore, 22 `LtHashes` Sidecar)

1. **`0x38c51f0` Count-based Maintenance (`m01`..`m15`)**:
   - Propagates `scan_checkpoints` (`0x4468e30`) errors before sorting/warning/removing, regardless of `keep`.
   - Stable descending unsigned `u64` sort (`len < 2` skipped, `2 <= len <= 20` native `0x436cb90`, `len >= 21` `0x64e9268 -> 0x36f2690`), keeping aliases in separate slots and preserving tie order.
   - Emits `"pruning old evm state checkpoints: n_keep=..., first=Some(...), last=Some(...)"` only when the tail is non-empty, initializes the warn label `Once` gate `0x64f01a8` when uninitialized, rechecks `is_dir` on every occurrence (including repeated paths), invokes `0x1561530` with `"remove_dir"` and `rcx=0` (default `[0.001, 0.05, 1.0]` schedule), drops exhausted retry errors via their vtable without aborting, and frees all heap allocations (`leaks=0`).
2. **`0x44681e0` Two-Mode EVM Restore (`r01`..`r16`)**:
   - Checks build-mode `Once` (`0x64f01d8`), checks `is_dir(home)`, and creates missing homes recursively with mode `0o777` (panicking at `db/src/db_home.rs:286:44` via `0x1500b90` `"ensure_dirs {}: {}"` on failure).
   - Mode `0` (`CheckpointMode::Zero`): single `cp -al` copy (`"{selected}/EvmState"` -> `home`, `hardlink=1`, fatal at `291:88`) then non-fatal `cp_checkpoint_height` write (`317:27`).
   - Mode `1` (`CheckpointMode::Checkpoint`): live copy -> `is_file("{home}/checkpoint/{height}/CHECKPOINT_COMPLETE_EVMSTATE")`: if present, skips backup/marker/sidecar; otherwise runs backup copy (`302:106`), non-fatal marker touch (`base/src/fu.rs:256:23`, dropping error and continuing), build-mode check, conditional `is_file("{selected}/lt_hashes.json")` -> fatal `copy_file` (`310:34`, blocking height write on error), then non-fatal `cp_checkpoint_height` write (`317:27`) and verbatim 48-byte `DbHome` return.
3. **`0x422e730` `read_from_file::<LtHashes>` (`l01`..`l22`)**:
   - Expands `~/` via native `0x1500c10` (`STATIC_CONFIG.cham_dir`), checks `is_file` (`0x1500d20`) BEFORE any open (rejecting missing paths, directories, and FIFOs without blocking via `"missing file: {path}"` truncated at 10,000 bytes with `"[...]"` by native `0x41ca900`).
   - Dispatches via `Path::extension().eq_ignore_ascii_case("rmp")` (excluding non-`Normal` components, `..`, dotfiles like `.rmp`, and non-`.rmp` extensions): `.rmp`/`.RMP`/`.RmP` uses `fs::read` (`"read: {}: {}"`) + `rmp_serde::from_slice` with `max_depth=32` (`"rmp_from_slice: {}: {}"`); JSON arm uses `fs::read_to_string` (`"read_to_string: {}: {}"`) + `serde_json::from_str` (`"serde_json::from_str: {}: {}"`), returning the full `6,192`-byte (`3 * 0x810 B`) `LtHashes` payload on success with zero leaks.
4. **Parity & Build Notes**:
   - **Zero semantic Rust divergences found** across `maintenance.rs`, `retention.rs`, `restore.rs`, `rocksdb-checkpoint/retry.rs`, and `checkpoint-hash/cache.rs`.
   - **Offline `aarch64` build fix in `src/node115-db/checkpoint-hash/{Cargo.toml,Cargo.lock}`**: updated the `[patch.crates-io]` entry from `cpufeatures-0.3.1` (whose stripped `Cargo.toml` omits `libc` on Apple Silicon `aarch64`) to the repo's vendored `cpufeatures-0.3.2` + `libc-0.2.191`, leaving `src/node115-db/vendor/cpufeatures-0.3.1` untouched so existing vendored-crate proof hashes remain intact.

## Mutation Controls & Poison Independence

- **Caller-buffer poison independence**: `53/53` vectors produce identical outputs across `0xA5`, `0x00`, and `0xCC` fills.
- **26/26 surgical ELF mutants KILLED purely semantically** (`semantic_only=26/26`, zero unmapped-memory fault catches; `objdump_verified=21/21` GNU `objdump -d -Mintel` `.text` mutants + `5/5` `.rodata` mutants).
- **16/16 isolated Rust mutants KILLED** (`rc=101`, `"test result: FAILED."` in an isolated temporary copy): 10 across `src/node115-db/{src/db_home/{retention,maintenance,restore}.rs,rocksdb-checkpoint/retry.rs}` + 6 in `src/node115-db/checkpoint-hash/cache.rs`.

## Reproduce

```sh
export PATH="/opt/homebrew/opt/binutils/bin:$PATH"
p=research/work-items/RE-009-i3910-db-home-maintenance-restore-emulation-115
python3 -Bu "$p/verify.py" --check | diff -u "$p/offline.log" -
python3 -O "$p/verify.py" --check   # must exit non-zero (-O guard)
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
rustfmt --edition 2024 --check src/node115-db/tests/db_home_maintenance_restore_emulation_115.rs src/node115-db/checkpoint-hash/tests/lt_hashes_emulation_115.rs
cargo test --manifest-path src/node115-db/Cargo.toml --offline --locked --test db_home_maintenance_restore_emulation_115
cargo test --manifest-path src/node115-db/Cargo.toml --offline --locked --release --test db_home_maintenance_restore_emulation_115
cargo test --manifest-path src/node115-db/checkpoint-hash/Cargo.toml --offline --locked
cargo test --manifest-path src/node115-db/checkpoint-hash/Cargo.toml --offline --locked --release
cargo clippy --manifest-path src/node115-db/Cargo.toml --offline --locked --no-deps --all-targets
cargo clippy --manifest-path src/node115-db/checkpoint-hash/Cargo.toml --offline --locked --no-deps --all-targets
RUSTDOCFLAGS="-D warnings" cargo doc --manifest-path src/node115-db/Cargo.toml --offline --locked --no-deps
RUSTDOCFLAGS="-D warnings" cargo doc --manifest-path src/node115-db/checkpoint-hash/Cargo.toml --offline --locked --no-deps
CARGO_TARGET_DIR=/tmp/hl-node-check-target cargo check --manifest-path src/hl-node/Cargo.toml --offline --locked
```
