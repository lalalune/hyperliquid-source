# RE-009 (`#3910`): Offline `#115` Emulation & Parity Closure for `block_reader` / `archive-block` Point Read, Stored Block Decode, Tx Index & Admission

- **Component ID**: `db` / `node115-archive-block` (`RE-009`), issue [#3910](https://github.com/lalalune/hyperliquid-source/issues/3910).
- **Target binary**: Linux x86-64 node `#115` (`artifacts/node/115/hl-node`, `105,896,032` bytes), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Source base**: `origin/main` `619f06ac4e4e66dc847fef76b4144156ce80cfb5`.
- **Execution safety**: Static ELF byte inspection and offline `tools/x86_115.py` interpretation only. Captured binaries are never executed.
- **Claim status**:
  - **Observations**: exact `.eh_frame` FDE intervals for `24` functions (`4` primary targets + `18` executed native helpers + `2` static-only unwind/unreachable callees, all verified against `tools/x86_115.py` and GNU `readelf --debug-dump=frames`), direct `.text` `E8` caller scans + `R_X86_64_RELATIVE` slot `0x64e25a8 -> 0x41d5d90`, `21` `R_X86_64_RELATIVE` GOT slots, `6` `R_X86_64_GLOB_DAT` libc slots, `4` `.rodata` constants (`EMPTY_ROOT_HASH` at `0x457c40`, `EMPTY_OMMER_HASH` at `0x457d80`, `"{}: {}"` template at `0x4304a5`, `"EVM block hash mismatch"` at `0x7ddeb9`), the 7-entry error-drop jump table at `0x5f2b14`, `69` native emulation vectors (`vectors.jsonl`), and `100%` of all reachable non-dead instructions in all four target FDEs (`84/84` in `0x2698f40`, `80/80` in `0x26985d0`, `182/182` in `0x2698760`, `138/138` in `0x41d5d90`).
  - **Inferences**: Rust type/function names (`BlockReader`, `decode_stored`, `StoredDecodeError`, `Table::read<EvmTxLookup>`, `CheckedBlock::try_from`) describe observed `#115` layouts and control flow; upstream private source identifiers are not claimed.
  - **Unresolved / excluded**: unreachable `StoredDecodeError` tag-2 anyhow vtable drop (`0x26990ac..0x26990b5`), OOM `handle_alloc_error` calls (`0x2698970..0x2698981`, `0x2698a85..0x2698a92`), `OnceCell` uninitialized slow path (`0x41d6081..0x41d609a` -> `0x43ccd70`, unreachable because `0x176cc20` always initializes the cache to state `2`), and `_Unwind_Resume` landing pads (including `0x26ae850`).

## Binary-Grounded Findings & Parity Divergence Closed

1. **Exact native call closure (`24` `.eh_frame` FDEs verified, `22` executed natively as real `#115` machine code)**:
   - `0x2698f40..0x26990ca` (`394 B`, `93` insns, `84/84` reachable): `BlockReader::point` (`src/node115-db/archive-block/reader.rs`). Builds `[prefix, [], height.to_be_bytes()].concat()` via `0x26990d0` -> `0x2697f20` -> `0x231fef0`, invokes `OwnedDatabase::get_pinned` (`0x2a0d810`), destroys every returned pin via `0x64e61b8`, and maps missing pins, DB errors, and `decode_stored` failures to `Option::None` (niche tag `2`).
   - `0x26985d0..0x269875e` (`398 B`, `94` insns, `80/80` reachable): `decode_stored` (`src/node115-db/archive-block/stored.rs`, `lib.rs`). Constructs an `rmp_serde::Deserializer` with `max_depth = 32` (`0x20` at `[rsp+0x42]`), decodes `CheckedArchiveRow` via `0x1968f20` without requiring trailing-byte exhaustion, and on failure base64-encodes the entire original input via `0x26e2a80` -> `0x1607710`, formats `"{err}: {b64}"` via `0x141e3a0` (`0x5c3ee30` + `0x262da70` + `0x4304a5`), drops `rmp_serde::decode::Error` via jump table `0x5f2b14`, and writes `Result::Err` (`[rbx] = 2`, `[rbx+8] = 4`).
   - `0x2698760..0x2698b16` (`950 B`, `224` insns, `182/182` reachable): `Table::read<EvmTxLookup>` (`src/node115-db/archive-block/index.rs`). Handles both non-empty and empty prefix paths (`0x2698956`), builds `[[prefix, hash].concat(), []].concat()` via `0x231fef0`, calls `0x2a0d810`, deserializes `EvmTxLookup` via `0x1a17fb0` (`max_depth = 32`, camelCase `blockNumber`/`index`, array `[u64, u64]`, integer keys, unknown-field skip, trailing-byte tolerance), destroys the pin on both success and failure, and maps DB errors, missing pins, and decode errors to `None`.
   - `0x41d5d90..0x41d60cc` (`828 B`, `153` insns, `138/138` reachable): `CheckedBlock::try_from` (`src/node115-db/archive-block/checked.rs`), invoked via `R_X86_64_RELATIVE` slot `0x64e25a8` from `0x1968f20`. Assembles `CheckedBlock` via `0x176cc20`, computes `Header::hash_slow` via `0x1426dc0` -> `0x1427910` -> real `#115` Keccak-f[1600] (`0x633a380`/`0x633a000`/`0x633a460`), computes ommers/tx/withdrawals trie roots via `0x432b940`/`0x43140f0`/`0x1439bc0`, overrides expected `(state_root, withdrawals_root)` to `(EMPTY_ROOT_HASH, Some(EMPTY_ROOT_HASH))` iff `header.number == 0` (independent of the DB key height), leaves `receipts_root` unchecked, and enforces `body.ommers.is_empty()` plus all five root/hash equalities.
   - Only jemalloc (`0x64df480`, `0x64df598`, `0x64df4a0`, `0x64df588`), libc (`memcpy`/`memmove`/`memset`/`memcmp`/`strlen`/`free`), and RocksDB C FFI (`0x64e61a0`, `0x64e5b88`, `0x64e6f60`, `0x64e61b0`, `0x64e61b8`) GOT slots are hooked.

2. **Real `#115` vs Rust Divergence Found & Fixed (`src/node115-db/archive-block/checked.rs`)**:
   - **Observed in `#115`**: Every rejection branch in `0x41d5d90` jumps to `0x41d5f85` (`mov word ptr [rbx+0x10], 0x165`), writing error discriminant `0x165` (`357`), which `#115`'s `Error::Display` (`0x46ef710`, arm `0x46f12b7`, `.rodata` `0x7ddeb9`, `23 B`) formats as **`"EVM block hash mismatch"`**. Consequently `0x26985d0` (`decode_stored`) emits `StoredDecodeError::Message("EVM block hash mismatch: <base64(input)>")`.
   - **Previous Rust (`checked.rs:137`)**: Returned local placeholder `"invalid archived block"`, causing `decode_stored` and `CheckedBlock::try_from` to diverge on every admission-rejection input.
   - **Fix**: Updated `const INVALID: &str = "EVM block hash mismatch";` in `src/node115-db/archive-block/checked.rs`, updated the assertion in `src/node115-db/archive-block/tests/admission.rs`, and truthfully re-pinned the affected external manifests (`RE-009-node115-archive-header-layout/MANIFEST.sha256`, `RE-009-node115-archive-value-ownership/MANIFEST.sha256`).
   - **Historical rebuild-snapshot caveat**: Changing `const INVALID` from `"invalid archived block"` (`22 B` / `0x16`) to `"EVM block hash mismatch"` (`23 B` / `0x17`) updates the compiled `x86_64-unknown-linux-gnu --release` immediate string-length store in `CheckedBlock::try_from` (`0x41d5d90`) from `0x16` to `0x17`. Re-pinning `RE-009-node115-archive-header-layout/MANIFEST.sha256` keeps manifest SHA-256 verification green (and neither `RE-009-node115-archive-joins` nor `RE-009-node115-archive-value-ownership` snapshots `0x41d5d90`), **but** re-running the historical Linux x86-64 rebuild checks in `RE-009-node115-archive-admission/check.sh` (`verify_admission.py:338`) or `RE-009-node115-archive-header-layout/check.sh` (`verify_layout.py:96-107`, `280-282`, which check exact `rebuilt.hex`/`records.json` snapshots and a strict 14-displacement layout-only diff) will diverge on that `0x16 -> 0x17` immediate in `0x41d5d90` unless those historical Linux snapshots are regenerated separately.

3. **Offline Build Blocker Fixed (`src/node115-db/archive-block/Cargo.toml`, `Cargo.lock`)**:
   - `archive-block/Cargo.toml` previously patched `cpufeatures` to `../vendor/cpufeatures-0.3.1`, whose upstream `Cargo.toml` omits `libc` target dependencies on `aarch64`, breaking `cargo test --offline --locked` on macOS/Linux ARM64 hosts.
   - Switched that single `[patch.crates-io]` line to the already-vendored `../../node115-l1-block-number-precompile/vendor/cpufeatures-0.3.2`, updated `archive-block/Cargo.lock`, and truthfully re-pinned `RE-009-node115-archive-joins/MANIFEST.sha256`.

## Pure-Rust Differential Suite

- New integration test `src/node115-db/archive-block/tests/block_reader_emulation_115.rs` (`#![forbid(unsafe_code)]`, zero new crate dependencies):
  - Default features: parses `vectors.jsonl` and cross-checks all `37` `decode_stored` + `checked_block` vectors against `CheckedArchiveRow::decode` and direct `CheckedBlock::try_from`.
  - `--features archive-index`: additionally cross-checks exact `StoredDecodeError::Message("{err}: {b64}")` (`tag == 4`) via `decode_stored`, plus RocksDB-backed `BlockReader::block` (`0x2698f40`) and `ArchiveIndex::transaction` (`0x2698760`) across all `69` vectors.

## Reproduce & Verify

The manifest checks both the current `lib.rs` and the
[earlier reader input](../RE-009-node115-archive-joins/#replaying-the-original-archive-types).
The Rust mutants use the current crate unless run in that scratch checkout.

```sh
PATH="/opt/homebrew/opt/binutils/bin:$PATH" python3 -Bu research/work-items/RE-009-i3910-block-reader-emulation-115/verify.py --check | diff -u research/work-items/RE-009-i3910-block-reader-emulation-115/offline.log -
python3 -O research/work-items/RE-009-i3910-block-reader-emulation-115/verify.py --check   # exits non-zero (-O guard)
(cd research/work-items/RE-009-i3910-block-reader-emulation-115 && shasum -a 256 -c MANIFEST.sha256)
cargo fmt --manifest-path src/node115-db/archive-block/Cargo.toml --check
cargo test --manifest-path src/node115-db/archive-block/Cargo.toml --offline --locked
cargo test --manifest-path src/node115-db/archive-block/Cargo.toml --offline --locked --features archive-index
cargo test --manifest-path src/node115-db/archive-block/Cargo.toml --offline --locked --release
cargo test --manifest-path src/node115-db/archive-block/Cargo.toml --offline --locked --release --features archive-index
cargo clippy --manifest-path src/node115-db/archive-block/Cargo.toml --offline --locked --no-deps --all-targets -- -D warnings
cargo clippy --manifest-path src/node115-db/archive-block/Cargo.toml --offline --locked --no-deps --all-targets --features archive-index
RUSTDOCFLAGS="-D warnings" cargo doc --manifest-path src/node115-db/archive-block/Cargo.toml --offline --locked --no-deps --features archive-index
CARGO_TARGET_DIR=/tmp/hl-node-check-target cargo check --manifest-path src/hl-node/Cargo.toml --offline --locked
```

## Results Summary

| Check | Result |
| --- | --- |
| Exact `.eh_frame` FDEs (`tools/x86_115.py` + GNU `readelf -wf`) | `24 / 24` verified (`22` live native + `2` static-only unwind/unreachable) |
| GOT & rodata anchors | `21/21` RELATIVE, `6/6` GLOB_DAT, `4/4` rodata, `7/7` jump table `0x5f2b14` |
| Emulated vectors | `69` (`10` `point`, `14` `decode_stored`, `22` `tx_index`, `23` `checked_block`), `1,345,629` live steps |
| Poison independence (`0xA5` / `0x00` / `0xCC`) | `69 / 69` vectors identical |
| Target reachable instruction coverage | `0x2698f40`: `84/84` (`84/93`); `0x26985d0`: `80/80` (`80/94`); `0x2698760`: `182/182` (`182/224`); `0x41d5d90`: `138/138` (`138/153`) |
| `vectors.jsonl` SHA-256 | `ac6a8308af98c97951087dbaf9468cb7eaf44f4f80b1ad7ebca9721101830664` |
| Surgical ELF mutants (GNU `objdump`-verified, pure semantic) | `27 / 27` KILLED (`objdump_verified=27/27`, `semantic=27/27`) |
| Isolated Rust mutants (`rc == 101`, `test result: FAILED.`) | `16 / 16` KILLED across `reader.rs`, `lib.rs`, `stored.rs`, `index.rs`, `checked.rs` |
| Rust differential suite (`block_reader_emulation_115`) | `69 / 69` vectors PASS (debug & `--release`, default & `--features archive-index`) |
