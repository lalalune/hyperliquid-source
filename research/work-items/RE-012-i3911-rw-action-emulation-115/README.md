# RE-012 #3911: Offline `#115` Emulation & Parity Closure for `ProfiledRwLock` Action Observer `0x4772530`

- **Component**: `transport` (`src/net-utils`, task `RE-012`, issue `#3911`, window `node115-fp-rw-observers-4772530`)
- **Target binary**: Linux x86-64 node `#115`, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (authenticated before reading; never executed).
- **Method**: Full end-to-end offline x86-64 machine-code emulation of the `ProfiledRwLock` action observer closure `0x4772530..0x47729e3` (`1,203 B`) and all 7 native companion FDEs via `tools/x86_115.py`, differentially cross-checked against `src/net-utils/src/rw_lock.rs` (`Rules::compute`, `Rules::slow_abci`, `Access`) in `src/net-utils/tests/rw_action_emulation_115.rs` and against `src/net-utils/src/rw_lock/profiles.rs` (`profiles::factory`, `without_write_sampling`) via isolated Rust mutation controls.
- **Relationship to prior static packets**: [`RE-012-node115-rw-observers`](../RE-012-node115-rw-observers/README.md) and [`RE-012-node115-rw-action-variants`](../RE-012-node115-rw-action-variants/README.md) established that `0x4772530` (`1,203 B`, 289 insns) vs the ThinLTO rebuild (`1,212 B`, 290 insns) differs only in a 9-byte register-allocation/block-duplication outcome (`extent-mismatch`). This packet closes behavioral equivalence by executing the actual `#115` machine code offline across 75 vectors covering every reachable instruction and branch. No completion gate is flipped (`identity` stays false).

## Scope & Exact `.eh_frame` FDE Ranges

All 8 anchored FDEs are verified as exact half-open `[start, end)` extents against both `tools/x86_115.py`'s `.eh_frame` parser and GNU `readelf -wf`:

| Role | FDE Range | Size (B) | Coverage (insns) | Execution Mode |
| --- | --- | ---: | ---: | --- |
| `rw_action_observer` | `[0x4772530, 0x47729e3)` | 1,203 | 261 / 289 | Native `#115` (261/261 reachable; 28 unwind insns `>= 0x4772987` excluded) |
| `deque_binary_search` | `[0x476b250, 0x476b4d4)` | 644 | 175 / 176 | Native `#115` (175/175 reachable; unreachable `head==cap` guard `0x476b407` excluded) |
| `access_fmt` | `[0x4770c30, 0x4770c8e)` | 94 | 20 / 20 | Native `#115` via `0x64eb1a0` inside compact format template runner |
| `str_ref_fmt` | `[0x47735c0, 0x47735d3)` | 19 | 5 / 5 | Native `#115` called by `access_fmt` |
| `string_fmt` | `[0x476f480, 0x476f494)` | 20 | 5 / 5 | Native `#115` passed to `0x141e3a0` for `action`, `name`, `key` |
| `rw_action_call_once` | `[0x476fe80, 0x476fed1)` | 81 | 18 / 24 | Native `#115` (sole direct `E8` caller at `0x476fea0`; 6 unwind insns excluded) |
| `rw_action_capture_drop` | `[0x476ff50, 0x4770021)` | 209 | 50 / 64 | Native `#115` (vtable `+0x00`; 14 unwind insns excluded) |
| `btree_map_drop` | `[0x4766c60, 0x4766fb1)` | 849 | 134 / 209 | Native `#115` (leaf `0x118 B` & internal `0x178 B` node drops) |

- **Exact caller & vtable audit**: `.text` scan confirms `0x476fea0` (inside `0x476fe80`) is the sole direct `E8` caller of `0x4772530`; `.rela.dyn` scan confirms `0x64965e8` (`FnMut::call_mut`) and `0x64965f0` (`Fn::call`) in vtable `0x64965c8` are the sole `R_X86_64_RELATIVE` references to `0x4772530`.
- **Direct callees & GOT slots**: Direct callees of `0x4772530` are `0x476b250` (executed natively) and `0x63f0a50` (`_Unwind_Resume@plt`, unwind-only). The 4 GOT slots in `0x4772530` are pinned and modeled at their ABI boundaries: `0x64df6e8 -> 0x141e3a0` (`alloc::fmt::format`, interpreting real `#115` `.rodata` compact templates `0x434d7d`/`0x432e2d` and natively executing the `#115` `fmt` callbacks `0x4770c30`/`0x476f480`), `0x64dfb50` (`memcmp@GLIBC_2.2.5`, `R_X86_64_GLOB_DAT`), `0x64e1020 -> 0x1548bb0` (`Observer::new`, initializing the 608-byte `Observer` before `0x4772530` writes `secondary = Some(...)` and `scaled = true`), and `0x64df4a0 -> 0x635de30` (`sdallocx`, checking exact pointer/size/flags=0 and zero-leak deallocation hygiene).
- **Excluded**: Unwind landing pads (`_Unwind_Resume@plt`), global runtime configuration scaling inside `0x1548bb0`, and live binary execution.

## Emulated Semantics Verified (75 Vectors: 70 Direct, 5 `FnOnce::call_once`)

1. **Key & label formatting (`0x477254a..0x47725a9`, `0x47728b4..0x4772905`)**:
   - Lookup key `compute_{access}/{action}` from `.rodata` template `0x434d7d` via native `Access::fmt` (`0x4770c30`: `0 -> "read"` at `0x459f8c`, `1 -> "write"` at `0x7e1442`) and `String::fmt` (`0x476f480`).
   - Final observer label `profiled_rw_lock/{name}/{key}` from `.rodata` template `0x432e2d`, preserving empty strings, slashes, multi-byte UTF-8, and embedded NUL bytes verbatim.
2. **Independent primary & secondary threshold resolution (`0x47725ae..0x47728b0`)**:
   - Defaults from `.rodata`: primary `0.02` (`0x458d18`, `0x3f947ae147ae147b`), Read secondary `0.5` (`0x459490`, `0x3fe0000000000000`), Write secondary `0.25` (`0x459538`, `0x3fd0000000000000`).
   - `Option<L1Map<&str, f64>>` 3-way niche dispatch: `None` (`0x8000000000000001`), `Some(L1Map::Large)` (`0x8000000000000000`, empty `root == 0`, height-0 leaf, height-1 2-level, and height-2 3-level B-trees with `0x118 B` leaf / `0x178 B` internal nodes), and `Some(L1Map::Small)` (empty, single-element, contiguous multi-element, nonzero-head unwrapped, wrapped two-slice including `back[0]` boundary and `back_len == 1`).
   - Full unsigned byte-slice comparison including bytes after embedded `\0`, prefix length tie-breaking, UTF-8 high bytes (`>= 0x80`), and bit-exact IEEE-754 preservation (`-0.0`, `+inf`, `-inf`, quiet NaN payload `0x7ff8000000001337`, minimum subnormal, `f64::MAX`).
   - Representation-independence twins prove `Small` unwrapped == `Small` wrapped == `Large` height-1 B-tree on both hits and misses.
3. **Observer construction, sampling flags & deallocation hygiene (`0x4772906..0x4772986`, `0x476fe80..0x476fed1`)**:
   - Passes `mode = false` to `Observer::new` (`0x64e1020`), then installs `secondary = Some(val)` (`[out+0x00] = 1`, `[out+0x08] = bits`) and `scaled = true` (`[out+0x25c] = 1`).
   - Direct `0x4772530` frees `label`, `key`, and (when `action.cap != 0`) `action` while leaving capture state intact; `0x476fe80` produces identical outputs and drops `primary`, `secondary`, and `name` via `0x476ff50`/`0x4766c60` with zero leaked allocations.
   - All 75 vectors produce identical outputs across `0xA5`, `0x00`, and `0xCC` caller-buffer poison fills.
   - **Zero Rust divergences found**: `src/net-utils/src/rw_lock.rs` (`Rules::compute`, `Rules::slow_abci`, `Access`) and `src/net-utils/src/rw_lock/profiles.rs` (`profiles::factory`, `without_write_sampling`) match `#115 0x4772530` bit-for-bit across all 75 vectors.

## Mutation Controls

- **22/22 surgical ELF byte-patch mutants KILLED** (17 GNU-`objdump`-verified `.text` instruction mutants across `0x4772530`, `0x476b250`, `0x4770c30`, `0x476ff50` + 5 `.rodata` constant/template mutants).
- **16/16 isolated Rust mutants KILLED** (`rc=101`, `"test result: FAILED."`, run inside an isolated temporary copy of `src/net-utils`): 10 mutants in `src/net-utils/src/rw_lock.rs` killed by `src/net-utils/tests/rw_action_emulation_115.rs`, plus 6 mutants in `src/net-utils/src/rw_lock/profiles.rs` killed by `cargo test --features profiled-lock --lib rw_lock::profiles::tests`.

## Reproduce

```sh
export PATH="/opt/homebrew/opt/binutils/bin:$PATH"
p=research/work-items/RE-012-i3911-rw-action-emulation-115
python3 -Bu "$p/verify.py" --check | diff -u "$p/offline.log" -
python3 -O "$p/verify.py" --check   # must exit non-zero (-O guard)
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
cargo test --manifest-path src/net-utils/Cargo.toml --offline --locked
cargo test --manifest-path src/net-utils/Cargo.toml --offline --locked --release
cargo test --manifest-path src/net-utils/Cargo.toml --offline --locked --features profiled-lock -- rw_action_emulation_115
cargo clippy --manifest-path src/net-utils/Cargo.toml --offline --locked --no-deps --all-targets
cargo doc --manifest-path src/net-utils/Cargo.toml --offline --locked --no-deps
CARGO_TARGET_DIR=/tmp/hl-node-check-target cargo check --manifest-path src/hl-node/Cargo.toml --offline --locked
```
