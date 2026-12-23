# RE-009 #3910: Offline `#115` Emulation & Parity Closure for `load-latest-checkpoint` Twins (`0x25d3f20`, `0x59ffa30`)

- **Component**: `storage` (`src/node115-db`, task `RE-009`, issue `#3910`)
- **Target binary**: Linux x86-64 node `#115`, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (authenticated before reading; never executed).
- **Method**: Full end-to-end offline x86-64 machine-code emulation of both `#115` CGU-duplicated exact-height checkpoint loader twins (`0x25d3f20` and `0x59ffa30`, `2 × 3,467 B = 6,934 B`) plus `21` natively executed companion FDEs including `LimitedWriter::write_str` (`0x14cd3b0..0x14cd3f9`, `73 B`, `23/23` insns) (`37` exact `.eh_frame` FDEs statically anchored total) via `tools/x86_115.py`, differentially cross-checked across `28` deterministic paired vectors (`56` twin runs; `18` materialized end-to-end on isolated temp trees + `10` emulation-only vectors verified at the formatting/model layer) against `src/node115-db/src/db_home.rs`, `src/node115-db/src/db_home/{exact.rs,checkpoint.rs}`, `src/node115-checkpoint-discovery/src/{lib.rs,predicate.rs}`, and `src/node115-base/src/limited_display.rs` in `src/node115-db/tests/load_latest_checkpoint_twins_115.rs` (`#![forbid(unsafe_code)]`).
- **Relation to `0x4468c20` & `0x4468e30`**: In `#115`, `0x4468e30..0x44699c0` (`2,960 B`) is the standalone checkpoint directory scanner (`Result<Vec<(String, u64)>, anyhow::Error>`) and `0x4468c20..0x4468e26` (`518 B`) is its out-of-line exact-height wrapper (`Option<(String, u64)>`). Twins `0x25d3f20` and `0x59ffa30` (`3,467 B` each) are two CGU monomorphizations of that exact-height loader with the entire `0x4468e30` scan body inlined directly inside the `0x4468c20` selector, called at `0x2add106` (`0x2adce40..0x2ae00f8`), `0x2cc15de` (`0x2cc1120..0x2cc971b`) for Twin A and `0x5646a27` (`0x56467d0..0x56471a8`) for Twin B.
- **Prior static packets**: Complements [`RE-001-node115-loc-edge-25d3f9f`](../RE-001-node115-loc-edge-25d3f9f/README.md), [`RE-001-node115-location-59ffaaf`](../RE-001-node115-location-59ffaaf/README.md), [`RE-009-i11358-checkpoint-scan-callers`](../RE-009-i11358-checkpoint-scan-callers/README.md), [`RE-009-node115-checkpoint-discovery`](../RE-009-node115-checkpoint-discovery/README.md), and [`RE-009-node115-checkpoint-probes`](../RE-009-node115-checkpoint-probes/README.md) with full offline x86-64 emulation, exact twin isomorphism proof, poison-independence, and semantic ELF + Rust mutation testing. No completion gate is flipped.

## Scope, Exact `.eh_frame` FDE Ranges & Twin Isomorphism

All `37` anchored FDEs are verified as exact half-open `[start, end)` extents against both `tools/x86_115.py`'s `.eh_frame` parser and GNU `readelf -wf`:

| Role | FDE Range | Size (B) | Coverage (insns) | Notes |
| --- | --- | ---: | ---: | --- |
| `load_checkpoint_twin_a` | `[0x25d3f20, 0x25d4cab)` | 3,467 | 655 / 762 | 100% reachable (exact `107`-insn unvisited set: `5` unvisited align NOPs, compiler-dead zero-len/zero-cap/null-root guards, OOM panic, unwind pads `>= 0x25d4be6`) |
| `load_checkpoint_twin_b` | `[0x59ffa30, 0x5a007bb)` | 3,467 | 655 / 762 | 100% reachable (exact byte/step mirror of Twin A: `28,435` steps each) |
| `checkpoint_complete_marker_path` | `[0x1696b90, 0x1696d23)` | 403 | 66 / 96 | Shared native `"{path}/CHECKPOINT_COMPLETE_EVMSTATE"` formatter (shard `2`) |
| `twin_a_rsplit_next` / `twin_b_rsplit_next` | `[0x25fa9c0, 0x25fabb1)` / `[0x5a5d060, 0x5a5d251)` | 497 each | 83 / 133 each | Native `str::rsplit('/').next()` |
| `twin_a_limited_display` / `twin_b_limited_display` | `[0x2600610, 0x2600688)` / `[0x582a220, 0x582a298)` | 120 each | 28 / 28 each | Native `10,000`-byte UTF-8 budget + `"[...]"` suffix (`0x5f2605` / `0x9365e2`) |
| `limited_writer_write_str` | `[0x14cd3b0, 0x14cd3f9)` | 73 | 23 / 23 | Shared native `LimitedWriter::write_str` (incl. multi-byte UTF-8 rollback to `rcx > 0` & `rcx == 0`, plus `rem == 0` early return) |
| `exact_select_4468c20` / `scan_checkpoints_4468e30` | `[0x4468c20, 0x4468e26)` / `[0x4468e30, 0x44699c0)` | 518 / 2,960 | static anchor | Out-of-line counterpart & 5 direct `.text` callers verified |
| `27` Display/Debug/BTree/drop companions | see `EXACT_FDES` in `verify.py` | 6,830 | native / ABI | `15` Display/Debug companions executed natively; `12` BTree/anyhow/unwind helpers anchored |

- **Exact Twin Byte/Operand Diff (`0x25d3f20` vs `0x59ffa30`)**:
  - `762 / 762` decoded instructions match in offset, size, and opcode (`858` GNU `objdump` lines per twin including wrapped multi-byte instruction lines); `14` direct `E8` call sites targeting `9` distinct direct callees on each twin.
  - `660 / 762` instructions are byte-for-byte identical.
  - `79 / 762` instructions differ only in their 4-byte RIP-relative displacement and resolve to the exact same target VA (shared GOT slots, `0x64f01c0`/`0x64f01d8`/`0x63fe250`/`0x63fe278`, `.rodata` templates, shared `0x1696b90`, and `_Unwind_Resume@plt`).
  - `23 / 762` instructions differ only in their 4-byte RIP-relative displacement and resolve to the `16` exact CGU-mirror pairs (`14` same-size monomorphized helpers + `2` identical-content `Location` records: `db/src/db_home.rs:21:24` at `0x6432db8`/`0x64b7e78` and `library/alloc/src/collections/btree/map.rs:306:46` at `0x64304c0`/`0x64a3eb8`).
  - `0 / 762` structural or non-RIP diffs.
- **Static Anchor Checks**: `26/26` `R_X86_64_RELATIVE` GOT/table/vtable slots, `2/2` `R_X86_64_GLOB_DAT` (`0x64df508` `memcpy`, `0x64df9f8` `bcmp`), `16/16` `.rodata` templates/literals, `6/6` `.data.rel.ro` `Location` records, and full `.text` caller scans for `0x25d3f20`, `0x59ffa30`, `0x4468c20`, and `0x4468e30`.
- **Excluded**: Unwind landing pads (`_Unwind_Resume@plt`), OS syscalls behind ABI boundaries (`is_dir`, `is_file`, `dirs_in_dir`, `numeric_paths`), and live binary execution.

## Emulated Semantics Verified (28 Paired Vectors = 56 Twin Runs)

1. **Initial `Once` check & outer path formatting (`c01`..`c04`)**:
   - Reads shared `build_mode` `Once` gate `0x64f01d8` before formatting `"{home}/checkpoint"` (template `0x434739`), preserving trailing slashes (`"/db/home/"` -> `"/db/home//checkpoint"`) and empty homes (`""` -> `"/checkpoint"`).
   - If `is_dir(outer)` is false, formats `"checkpoint outer dir does not exist {outer}"` under `LimitedDisplay` (`10,000` UTF-8 bytes + `"[...]"`), frees `outer`, re-checks `0x64f01d8` while the error is live, writes `None` (`cap = 0x8000_0000_0000_0000`), and drops the error via its vtable (`leaks=0`).
2. **Directory listing & numeric path extraction (`c05`..`c08`)**:
   - Passes `Location(db/src/db_home.rs:21:24)` to `dirs_in_dir` (`0x1501290`); a listing `Err` skips formatting, frees `outer`, re-checks `0x64f01d8`, and drops the error.
   - Clones non-empty `BTreeSet<String>` (skipping clone when `len == 0`) for `numeric_paths` (`0x15623e0`, `suffix_len = 0`), keeping the original `BTreeSet<String>` alive for the `"no checkpoints to load: {btree_set:?}"` `LimitedDisplay` error when zero numeric paths are admitted.
3. **In-place descending reversal, `rsplit('/')` + `u64::from_str`, and two-stage marker probes (`c09`..`c28`)**:
   - Reverses admitted ascending paths in-place to descending order (skipping swap loop when `len == 1`).
   - Re-parses each entry's last `/` segment via native `rsplit('/').next()` + inline `u64::from_str` (accepting leading `+`, rejecting `""`, `"+"`, `"-"`, non-digits, `mul 10` overflow, and `add` carry overflow `18446744073709551616`; accepting `0` through `u64::MAX = 18446744073709551615`).
   - Probes `"{path}/CHECKPOINT_COMPLETE"` first; short-circuits on regular-file match, otherwise formats `"{path}/CHECKPOINT_COMPLETE_EVMSTATE"` via shared native `0x1696b90` (shard `2`) and probes `is_file`.
   - Rejected rows check `0x64f01d8` **twice** (`reject1`, `reject2`) before borrowing `&String` into `rejected`. When `completed` is empty, formats `"unable to load any current checkpoint from {paths:?} {rejected:?}"` under `LimitedDisplay`, re-checks `0x64f01d8` before dropping the error, and returns `None`.
   - When `completed` is non-empty, checks `0x64f01d8` once (`nonempty`), cleans up `rejected`/`paths`/`BTreeSet`/`outer`, and scans `completed` in order for the first row matching `elem.height == requested`, dropping preceding and trailing `String`s and freeing `completed` with `leaks=0`. An `Ok` height miss returns `None` **without** re-checking `0x64f01d8`.
4. **Rust Parity Audit & Honest Boundaries**:
   - **Zero semantic Rust divergences found** between `#115` `0x25d3f20`/`0x59ffa30` and `src/node115-db/src/db_home.rs` (`DbHome::find_checkpoint_at`, `checkpoint_subdir`) + `src/node115-db/src/db_home/exact.rs` (`exact::select`) + `src/node115-checkpoint-discovery/src/{lib.rs,predicate.rs}` + `src/node115-base/src/limited_display.rs`.
   - **Zero external `MANIFEST.sha256` files broken** across all `14,223` existing manifests on `origin/main` (`14,218` under `research/work-items/` + `5` under `provenance/migration-manifests/`; neither `src/node115-db/src/db_home.rs` nor `src/node115-checkpoint-discovery/src/lib.rs` required modification).
   - **Documented boundaries**: (a) For an empty home `""`, `CheckpointHome("").base()` emits native `"/checkpoint"`, whereas `DbHome::new(Path::new("")).checkpoint_subdir()` intentionally stays relative (`"checkpoint"`, pinned by `tests/checkpoint_home.rs`); (b) synthetic `numeric_paths_override`, `read_dir_err`, empty-home, and `>255`-byte filename vectors are verified in Rust at the formatting/model layer (`CheckpointHome::base()`, `ScanError::Display`, `LimitedDisplay`) rather than materialized as host filesystem directories.

## Mutation Controls & Poison Independence

- **Caller-buffer poison independence**: `28/28` vectors produce identical outputs across `0xA5`, `0x00`, and `0xCC` fills on **both** Twin A and Twin B.
- **46/46 surgical ELF mutants KILLED purely semantically** (`semantic_only=46/46`, `fault_kills=0`; `objdump_verified=39/39` GNU `objdump -d -Mintel` `.text` mutants across Twin A, Twin B, both `LimitedDisplay` companions, and native `LimitedWriter::write_str` `0x14cd3b0` + `7/7` `.rodata` template/suffix mutants).
- **16/16 isolated Rust mutants KILLED** (`rc=101`, `"test result: FAILED."` in an isolated temporary copy) across `src/node115-db/src/{db_home.rs,db_home/exact.rs,db_home/checkpoint.rs}`, `src/node115-checkpoint-discovery/src/{lib.rs,predicate.rs}`, and `src/node115-base/src/limited_display.rs`.

## Reproduce

```sh
export PATH="/opt/homebrew/opt/binutils/bin:$PATH"
p=research/work-items/RE-009-i3910-load-latest-checkpoint-twins-115
python3 -Bu "$p/verify.py" --check | diff -u "$p/offline.log" -
python3 -O "$p/verify.py" --check   # must exit non-zero (-O guard)
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
rustfmt --edition 2024 --check src/node115-db/tests/load_latest_checkpoint_twins_115.rs
cargo test --manifest-path src/node115-db/Cargo.toml --offline --locked --test load_latest_checkpoint_twins_115
cargo test --manifest-path src/node115-db/Cargo.toml --offline --locked --release --test load_latest_checkpoint_twins_115
cargo test --manifest-path src/node115-db/Cargo.toml --offline --locked --test checkpoint_home --test checkpoint_scan_layout --test checkpoint_current -- --test-threads=1
cargo clippy --manifest-path src/node115-db/Cargo.toml --offline --locked --no-deps --all-targets
RUSTDOCFLAGS="-D warnings" cargo doc --manifest-path src/node115-db/Cargo.toml --offline --locked --no-deps
CARGO_TARGET_DIR=/tmp/hl-node-check-target cargo check --manifest-path src/hl-node/Cargo.toml --offline --locked
```
