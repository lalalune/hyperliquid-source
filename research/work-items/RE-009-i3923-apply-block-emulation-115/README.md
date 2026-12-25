# RE-009 #3923: Offline `#115` Emulation & Reconstruction of `AbciEngine::apply_block` Core Body (`0x5a04e40`)

- **Component**: `abci` (task `RE-009`, issue `#3923`)
- **Target binary**: Linux x86-64 node `#115`, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (authenticated before reading; never executed).
- **Base commit**: `origin/main` `5198edd896`.
- **Method**: Full end-to-end offline x86-64 machine-code emulation of `AbciEngine::apply_block` (`0x5a04e40..0x5a065f8`, 6,072 B, 1,183 decoded instructions, 27 unique direct calls) via `tools/x86_115.py`, differentially cross-checked against `src/node115-abci/src/apply_block_115.rs` (`node115_abci::apply_block_115::apply_block_115`) in `src/node115-abci/tests/apply_block_emulation_115.rs`.
- **Claim status**:
  - **Observations**: exact `.eh_frame` half-open FDE ranges (`tools/x86_115.py` + GNU `readelf -wf`), all 17 GOT `R_X86_64_RELATIVE` slots, all 10 `.rodata` string / format-template anchors, all 10 `Location` records, primary-vs-sibling (`0x5a04e40` vs `0x5a06600`) call-table comparison, executed control flow (`1,018/1,018` reachable instructions = 100%), caller-buffer poison independence (`76/76` across `0xA5`/`0x00`/`0xCC`), post-state mutations, 249-byte (`0xf9`) return struct layout, ordered callee logs, and ELF/Rust mutation kill outcomes.
  - **Inferences**: human-readable role labels (`begin_block`, `apply_actions`, `zip_action_results`, `after_actions`, `end_block`, `post_apply_block`, `raw_history`, `digest_history`, `replay_counter`).
  - **Excluded / unresolved**: external callee bodies behind stubbed boundary hooks, unwind landing pads (`[0x5a0639c, 0x5a065f8)`, 140 insns), 10 dead alignment padding NOPs after unconditional jumps, 10 post-diverging-call `jmp`/`ud2` instructions, 5 provably dead pre-allocated `RawVec::grow_one` cold-path instructions (`0x5a051f7..0x5a05204`, `0x5a05286..0x5a05298`), live node execution, and byte identity. The monomorphized sibling `0x5a06600..0x5a07eb6` (6,326 B, 1,247 decoded insns, 30 direct calls) is structurally cross-anchored below and not separately emulated here. No completion gate changes (`identity` stays `false`).

## Scope & Exact `.eh_frame` FDE Ranges

All 45 anchored FDEs (primary, sibling, all 26 direct callees with FDEs, and all 17 GOT `R_X86_64_RELATIVE` targets) are verified as exact half-open `[start, end)` extents against both `tools/x86_115.py` and GNU `readelf -wf`:

| Role | FDE Range | Size (B) | Execution Mode |
| --- | --- | ---: | --- |
| `apply_block_primary` | `[0x5a04e40, 0x5a065f8)` | 6,072 | Native `#115` (`x86_115.py`, 1,018/1,018 reachable insns; 140 unwind + 10 pad + 10 post-diverge + 5 dead grow excluded) |
| `apply_block_sibling` | `[0x5a06600, 0x5a07eb6)` | 6,326 | Cross-anchored sibling (`1,247` decoded insns; 22 shared direct calls, 5 primary-only, 8 sibling-only) |
| `entry_clock_now` | `[0x5c842e0, 0x5c843a9)` | 201 | Direct-call boundary stub (`edi = 1`) |
| `tls_block_depth_addr` | `[0x150bfd0, 0x150bfe1)` | 17 | Direct-call boundary stub returning TLS `u64` depth cell |
| `begin_block` | `[0x5483850, 0x5483f43)` | 1,779 | Direct-call boundary stub (`ClockWords`, `round`, `is_replay` -> 24 B sret) |
| `drop_payload_iter` / `apply_actions` | `[0x59ce450, 0x59ce604)`, `[0x5486610, 0x5486717)` | 436 / 263 | Direct-call boundary stubs verifying zipped 32 B action inputs & processed count |
| `zip_action_results` / `map_entry_insert` | `[0x4e44ef0, 0x4e44fd0)`, `[0x4dd0010, 0x4dd0519)` | 224 / 1,289 | Direct-call boundary stubs verifying 40 B indexed headers, 56 B values, replaced `Vec` drops |
| `drop_replaced_elem` / `drop_merged_iter` / `after_actions` | `[0x5b232a0, 0x5b2343a)`, `[0x59d35b0, 0x59d3726)`, `[0x5b785d0, 0x5b78e3c)` | 410 / 374 / 2,156 | Direct-call boundary stubs verifying `L1MapIntoIter` tags `0`/`1`/`2` -> 24 B sret |
| `end_block` | `[0x54897e0, 0x548c8e0)` | 12,544 | Direct-call boundary stub (`is_replay` -> 72 B sret with raw & digest quorum vecs) |
| `record_quorum_digest` / `vecdeque_binary_search` | `[0x4e3a020, 0x4e3a1fd)`, `[0x57f8bb0, 0x57f8ccc)` | 477 / 284 | Direct-call boundary stubs verifying digest recording & `VecDeque` lookup |
| `save_bad_abci_state` | `[0x4e4a740, 0x4e4a95a)` | 538 | Direct-call boundary stub verifying `/tmp/evm_db_bad_abci_digest` & `/tmp/abci_state_bad_abci_digest.rmp` |
| `split_off_raw_history` / `split_off_digest_history` / `btree_into_iter_next` | `[0x4de4a60, 0x4de509a)`, `[0x4de5ad0, 0x4de603e)`, `[0x51e06d0, 0x51e0a7a)` | 1,594 / 1,390 / 938 | Direct-call boundary stubs verifying `saturating_add(1)` cutoff & `BTreeMap` drain |
| `post_apply_block` | `[0x5a07ec0, 0x5a0871c)` | 2,140 | Direct-call boundary stub returning 128 B sret (`[out + 0x78..+0xf8]`) |
| 17 GOT `R_X86_64_RELATIVE` targets | `0x64df480..0x64e80e0` | — | `alloc`, `handle_alloc_error`, `dealloc`, `panic_fmt`, `panic_str`, `once_call`, `utc_now`, `warn_log`, `assert_eq_*`, etc. |

- **`.rodata` & `Location` anchors**: all 10 `.rodata` strings / format templates (`freeze_height >= self.locus.context.height()`, `!self.state.is_frozen()`, `round > parent_round`, `features_ok`, `/tmp/evm_db_bad_abci_digest`, `/tmp/abci_state_bad_abci_digest.rmp`, `%Y-%m-%dT%H:%M:%S%.3fZ`, `new abci digests reached quorum`, `0x444d86`, `0x44c993`), both static path slices (`0x64b7ea8`, `0x64b7eb8`), and all 10 `Location` records (`exchange.rs:607:17`, `engine.rs:168,169,170,171,172,175,262,431`, `once.rs:219:20`).

## Emulated Semantics Verified (76 Vectors: 56 `ok`, 20 `panicked`)

1. **Six ordered pre-execution guards (`0x5a04ec3..0x5a04f5e`)**:
   - Guard 1: if `freeze_height == Some(fh)`, unsigned `fh < state.height` panics at `exchange.rs:607:17` and `fh == state.height` panics `!self.state.is_frozen()` at `engine.rs:168:13`.
   - Guard 2: unsigned `round <= parent_round` panics at `engine.rs:169:13`.
   - Guard 3: `state.round != parent_round` panics via `0x64e80d8` at `engine.rs:170:13`.
   - Guard 4: 128-bit `state.parent_time != block.parent_time` panics via `0x64e80e0` at `engine.rs:171:13`.
   - Guard 5: `header_actions != payload_actions` panics via `0x64dfa18` at `engine.rs:172:13`.
   - Guard 6: `[state + 0xb9a] != 3` panics `features_ok` at `engine.rs:175:17`.
2. **TLS block-depth guard & `begin_block` (`0x5a04f6f..0x5a04fee`, `0x5a055b5..0x5a055de`)**:
   - In non-replay mode (`[engine + 0x00] != 2`), saturating-increments the TLS depth cell via `0x150bfd0` before `begin_block` (`0x5483850`) and saturating-decrements it after `end_block` (`0x54897e0`). Replay mode (`2`) skips both updates and passes `is_replay = true`.
3. **Action zip, `1 << 63` niches, OOM, `map_c` merge/drop & `L1MapIntoIter` (`0x5a04fee..0x5a05596`)**:
   - Pre-allocates `vec_a` (`n << 5`) and `vec_b` (`n * 40`) when `n != 0` (`NULL` -> `handle_alloc_error(8, size)`).
   - Zips header/payload rows adding `+0x10` to `header.arc_ptr`, breaking early on payload `word0 == 1 << 63`, then drops remaining payload iterator (`0x59ce450`) and calls `apply_actions` (`0x5486610`).
   - Zips `vec_b` with action results (`0x4e44ef0`), inserts 56-byte entries into `map_c` (`0x4dd0010`) breaking early on `[elem + 0x28] == 1 << 63`, drops replaced `Vec` elements (`0x5b232a0`) and deallocates `cap << 6` bytes when `cap != 0`, and converts `map_c` into `L1MapIntoIter` tags `0` (`EmptyBTree`), `1` (`NonEmptyBTree`), or `2` (`VecDeque`) for `after_actions` (`0x5b785d0`).
4. **Replay mode vs quorum watermarks, `Once` gates, WARN log, local digest check & pruning (`0x5a055de..0x5a05fc1`)**:
   - Replay mode atomically increments `[[engine + 0x458] + 0x10]` (`lock incq`), asserts equality with `state.height` (`engine.rs:262:17`), and skips quorum/digest/pruning.
   - Normal mode updates both watermarks with unsigned `u64` max across 4x-unrolled + scalar loops, handles both cold `Once` gates (`0x64f01d8`, `0x64f01a8`), logs `"new abci digests reached quorum"` with optional timestamp dealloc, records each digest via `0x4e3a020`, verifies each quorum digest against `digest_history` (`BTreeMap<u64, Digest>` across null/empty/1-level/2-level/3-level trees OR `VecDeque<(u64, Digest)>` with ring wrap-around) using SSE `pcmpeqb` + `pand` + `pmovmskb == 0xffff` (dumping to `/tmp/evm_db_bad_abci_digest` + `/tmp/abci_state_bad_abci_digest.rmp` via `0x4e4a740` and panicking at `engine.rs:431:21` on mismatch), and prunes both history maps at `watermark.saturating_add(1)` (`0x4de4a60`, `0x4de5ad0`, `0x51e06d0` / `dealloc(cap * 40)`).
5. **`post_apply_block`, `freeze_changed`, 249-byte return struct & poison independence (`0x5a05fc1..0x5a060eb`)**:
   - Calls `0x5a07ec0`, computes `freeze_changed = (initial_freeze != post_freeze)` across all 5 `Option<u64>` transitions, copies all 249 bytes to `[out + 0x00..+0xf9]` without clobbering `[out + 0xf9..+0x100]`, and produces identical outputs across `0xA5`/`0x00`/`0xCC` caller-buffer poison fills on all 76/76 vectors.

## Rust Reconstruction & Differential Test Suite (`src/node115-abci`)

- **`src/node115-abci/src/apply_block_115.rs`** (wired in `src/node115-abci/src/lib.rs`): `#![forbid(unsafe_code)]` faithful reconstruction (`apply_block_115`, `ApplyBlockEngine115`, `ApplyBlockInput115`, `ApplyBlockHooks115`, `ApplyBlockReturn115`, `ApplyBlockPanic115`, `ApplyBlockCallEvent115`).
- **`src/node115-abci/tests/apply_block_emulation_115.rs`**: `#![forbid(unsafe_code)]` differential test suite loading all 76 rows from `vectors.jsonl` (asserting exact counts `76` total / `56 ok` / `20 panicked`) and cross-checking every return-struct field, panic payload, all 11 `ApplyBlockEngine115` post-state fields (including both post-`split_off` history maps), ordered callee events, and every argument received by all `ApplyBlockHooks115` callbacks.

## Mutation Controls

- **22/22 surgical GNU-`objdump`-verified ELF mutants (`M01..M22`)**: spanning all stages of `0x5a04e40`; every mutant is verified with GNU `objdump` (`objdump_verified=22/22`), terminates cleanly (`fault_kills=0`), and is killed purely semantically.
- **16/16 isolated temp-copy Rust mutants (`R01..R16`)**: applied to `src/node115-abci/src/apply_block_115.rs` in an isolated temporary directory without modifying tracked files; every mutant fails `apply_block_emulation_115` with `rc=101` and `"test result: FAILED."`.

## Reproduce

```sh
export PATH="/opt/homebrew/opt/binutils/bin:$PATH"
p=research/work-items/RE-009-i3923-apply-block-emulation-115
python3 -Bu "$p/verify.py" --check | diff -u "$p/offline.log" -
! python3 -O "$p/verify.py" --check
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
rustfmt --edition 2024 --check src/node115-abci/src/apply_block_115.rs src/node115-abci/tests/apply_block_emulation_115.rs
rustfmt --edition 2024 --emit stdout < src/node115-abci/src/lib.rs | diff -u src/node115-abci/src/lib.rs -
cargo test --manifest-path src/node115-abci/Cargo.toml --offline --locked
cargo test --manifest-path src/node115-abci/Cargo.toml --offline --locked --release
cargo clippy --manifest-path src/node115-abci/Cargo.toml --offline --locked --no-deps --all-targets
cargo doc --manifest-path src/node115-abci/Cargo.toml --offline --locked --no-deps
CARGO_TARGET_DIR=/tmp/hl-node-check-target cargo check --manifest-path src/hl-node/Cargo.toml --offline --locked
```
