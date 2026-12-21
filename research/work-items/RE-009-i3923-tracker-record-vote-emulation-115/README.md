# RE-009 #3923: Offline `#115` Emulation & Reconstruction of `tracker_record_vote` Twins (`0x27606d0`, `0x2760bc0`)

- **Component**: `abci` (task `RE-009`, issue `#3923`)
- **Target binary**: Linux x86-64 node `#115`, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (authenticated before reading; never executed).
- **Base commit**: `origin/main` `619f06ac4e`.
- **Method**: Full end-to-end offline x86-64 machine-code emulation of both `tracker_record_vote` monomorphizations (`0x27606d0` and `0x2760bc0`, 1,260 B each) together with their native companion watermark/schedule/seal/prune tail helpers (`0x27605d0` and `0x27604d0`, 253 B each) via `tools/x86_115.py`, differentially cross-checked against `src/node115-abci/src/hash_signature_tracker` (`HashSignatureTracker::record_vote_115`) in `src/node115-abci/tests/tracker_record_vote_emulation_115.rs`.
- **Claim status**:
  - **Observations**: exact `.eh_frame` half-open FDE ranges (`tools/x86_115.py` + GNU `readelf -wf`), GOT `R_X86_64_RELATIVE` / `R_X86_64_GLOB_DAT` (`memcmp`) slots, `.rodata` source string & `Location` records, twin byte/instruction diffs, executed control flow, tracker memory writes, wire return discriminants (`0x1a2` / `0x95`), ordered callee logs, and mutation kill outcomes.
  - **Inferences**: human-readable role labels (`predicate`, `recover`, `check`, `prior_lookup`, `insert`, `watermark_step`, `boundary_digest`, `seal_marker`).
  - **Excluded / unresolved**: external callee bodies behind stubbed hooks (`0x3c3a3f0`, `0x3c3d240`, `0x36ca5b0`, `0x2bafce0`/`0x2baff80`, `0x28aeac0`/`0x28b2f10`, `0x2daf740`, `0x28ac490`/`0x28aced0`, `0x277e390`, `0x277d220`, `0x4524e40`), unwind landing pads (`[0x2760b7c, 0x2760bbc)` / `[0x276106c, 0x27610ac)`), live node execution, and byte identity. The separate 1,491 B inlined-step sibling pair (`0x5afa7f0` / `0x5afadd0`) is cross-anchored below and already studied in `RE-009-i3923-hash-signature-record-inline-115`. No completion gate changes (`identity` stays `false`).

## Scope & Exact `.eh_frame` FDE Ranges

All 19 anchored FDEs are verified as exact half-open `[start, end)` extents against both `tools/x86_115.py` and GNU `readelf -wf`:

| Role | FDE Range | Size (B) | Execution Mode |
| --- | --- | ---: | --- |
| `tracker_record_vote_a` | `[0x27606d0, 0x2760bbc)` | 1,260 | Native `#115` (`x86_115.py`, 243/243 reachable insns; 1 pad + 16 unwind excluded) |
| `tracker_record_vote_b` | `[0x2760bc0, 0x27610ac)` | 1,260 | Native `#115` (`x86_115.py`, 243/243 reachable insns; 1 pad + 16 unwind excluded) |
| `watermark_step_a` | `[0x27605d0, 0x27606cd)` | 253 | Native `#115` (`x86_115.py`, 60/60 insns = 100%) |
| `watermark_step_b` | `[0x27604d0, 0x27605cd)` | 253 | Native `#115` (`x86_115.py`, 60/60 insns = 100%) |
| `prior_lookup_a` / `_b` | `[0x2bafce0, 0x2baff7a)`, `[0x2baff80, 0x2bb021a)` | 666 | Direct-call boundary stub returning `Option<Vec<[u8; 32]>>` niche/cap |
| `insert_a` / `_b` | `[0x28aeac0, 0x28b02a9)`, `[0x28b2f10, 0x28b46f9)` | 6,121 | Direct-call boundary stub capturing 54-byte record & 0x48-byte block |
| `drop_check` / `drop_old` | `[0x277e390, 0x277e683)`, `[0x277d220, 0x277d38a)` | 755 / 362 | Direct-call boundary stubs recording ordered drops |
| `schedule_insert` | `[0x2daf740, 0x2dafc0d)` | 1,229 | Direct-call boundary stub verifying `tracker+0x60`, `ctx+0x60`, line `174:42` |
| `prune_a` / `_b` | `[0x28ac490, 0x28acecb)`, `[0x28aced0, 0x28ad90b)` | 2,619 | Direct-call boundary stub capturing cutoff, line `184:22`, returned cap |
| `predicate` / `recover` / `check` / `report` | `[0x3c3a3f0, 0x3c3a6f2)`, `[0x3c3d240, 0x3c3d47d)`, `[0x36ca5b0, 0x36ca93b)`, `[0x4524e40, 0x4524fb1)` | 770 / 573 / 907 / 369 | GOT `R_X86_64_RELATIVE` slot boundary stubs (`0x64e6470`, `0x64e4f18`, `0x64e6478`, `0x64e4ea8`) |
| `inline_sibling_a` / `_b` | `[0x5afa7f0, 0x5afadc3)`, `[0x5afadd0, 0x5afb3a3)` | 1,491 | Separate inlined-step sibling pair (cross-anchored only; covered by `RE-009-i3923-hash-signature-record-inline-115`) |

- **Relocation & `.rodata` anchors**: 7/7 `R_X86_64_RELATIVE` GOT slots (`predicate`, `recover`, `check`, `report`, `dealloc`, `once`, `abort_in_drop`), `R_X86_64_GLOB_DAT` `memcmp@0x64dfb50`, unique `.rodata` source string `l1/src/abci/hash_signature_tracker.rs`, and all 4 `Location` records (`0x643b2c0` `174:42`, `0x643b2d8` `184:22`, `0x643b2f0` `107:28`, `0x643b308` `123:32`).
- **Twin byte/instruction diffs**:
  - `0x27606d0` ~ `0x2760bc0`: 260/260 instructions identical in opcode & size; exactly 21 differing instructions (11 RIP-relative slot/Location displacements, 8 direct `rel32` calls including the 3 monomorphized twin callees `prior`, `insert`, `watermark_step`, and 2 `mov edi, imm32` report-code immediates `10` vs `11`).
  - `0x27605d0` ~ `0x27604d0`: 60/60 instructions identical in opcode & size; exactly 11 differing instructions (9 RIP-relative displacements and 2 direct `rel32` calls including monomorphized `prune` `0x28ac490` vs `0x28aced0`).

## Emulated Semantics Verified (77 Vectors: 24 `Ok(true)`, 48 `Ok(false)`, 5 `Err(0x95)`)

1. **Pre-seal boundary digest write (`0x2760742..0x2760780`)**:
   - After `predicate(vset, flag, sig)` (`0x64e6470`), if `tracker[+0x90] == 0` (unsealed), `height == arg7.boundary`, and `predicate == true`, `#115` writes `tracker[+0x91] = 1` (`Some`) and copies the 32-byte vote hash to `tracker[+0x92..+0xb2]`.
   - Fires **before** `recover`/`check`, so it persists even when the vote exits early with `Ok(false)` (`pred == true`, `check == Err`, `!member`).
2. **Signer recovery & inlined `BTreeSet<[u8; 20]>::contains` (`0x2760785..0x27608b9`)**:
   - Exercises `recover == None`, `NULL` B-tree root, non-null empty root (`len == 0`), 1-key and full 11-key leaves, 2-level B-trees (29 keys, fanout 4, including separator hits and rightmost-edge descent via `0x2760860`), and 3-level B-trees (`height == 2`, 26 keys).
3. **Check gate & early-return matrix (`0x27608ba..0x2760911`, `0x2760b62..0x2760b72`)**:
   - `check == Ok(0x1a2)` extracts `[u8; 32]` at `+2..+34`. Any other 16-bit tag (including neighbors `0x1a1` and `0x1a3`) calls `drop_check` (`0x277e390`).
   - If `check == Err` and `!member`: returns `Err(0x0095)` (leaving `[out + 2]` untouched at caller poison!) when `!predicate`, or `Ok(false)` (`0x01a2`, `[out + 2] = 0`) when `predicate == true`.
   - If `check == Err` and `member == true`: continues into `prior_lookup` and `insert` with `(None, Some(signer))`.
4. **Prior lookup niche & dealloc (`0x2760911..0x2760988`)**:
   - `Option<Vec<[u8; 32]>>` `None` niche is `1 << 63` (`neg rax; jo`). Any other capacity emits `report(code, line 107)` (`10` in twin A, `11` in twin B) and deallocates `(cap << 5) & u64::MAX` bytes iff `cap != 0`.
5. **Insert 54-byte record, `Option<Replaced>` niche & SSE 32-byte digest compare (`0x2760988..0x2760b40`)**:
   - Assembles `(Option<[u8; 32]>, Option<[u8; 20]>)` + 72-byte `block_payload`.
   - `None` niche is `(1 << 63) + 1` (`inc r14; cmp rbx, r14`). On `Some`, compares `old[+0x40..+0x60]` vs `msg.hash` via `pcmpeqb` + `pand` + `pmovmskb` (`== 0xffff`), emitting `report(code, line 123)` on any mismatch across low/high 16-byte lanes (verified at bytes 0, 15, 16, and 31).
6. **Native companion tail (`0x27605d0` / `0x27604d0`)**:
   - Unsigned `u64` max watermark (`cmp; cmova` at `+0x80`), cold `Once` gate (`0x64f01d8`), schedule insert (`0x2daf740`, line `174:42`), atomic seal + boundary-digest clear (`mov WORD PTR [r14+0x90], 0x1` setting `sealed = 1` AND clearing `+0x91 = 0` iff `height == boundary`), saturating 50,000-height prune cutoff (`sub rbx, 0xc350; cmovb`, line `184:22`), and non-empty `Vec<u64>` dealloc (`cap << 3`).
7. **Poison independence & twin parity**:
   - All 77/77 vectors produce identical semantic outputs across caller-buffer poison fills `0xA5`, `0x00`, and `0xCC` (and leave `[out + 2]` untouched on `Err(0x95)` and adjacent tracker bytes untouched).
   - `0` twin disagreements between `0x27606d0` and `0x2760bc0`.

## Rust Reconstruction & Parity Closure (`src/node115-abci`)

- **`src/node115-abci/src/hash_signature_tracker.rs`**: added `pub boundary_digest: Option<Digest>` (`tracker + 0x91..+0xb2`) and updated `schedule_selection` to clear `self.boundary_digest = None` alongside `self.seal_marker = true`, closing the parity gap previously noted in `RE-009-i3923-hash-signature-record-inline-115`.
- **`src/node115-abci/src/hash_signature_tracker/record_vote.rs`**: independently authored `#![forbid(unsafe_code)]` reconstruction (`HashSignatureTracker::record_vote_115`, `TrackerRecordTwin`, `TrackerVoteMessage`, `TrackerVoteRecord`, `TrackerRecordVoteHooks`, `TrackerRecordVoteOutcome`, `TrackerVoteCallEvent`).
- **`src/node115-abci/tests/tracker_record_vote_emulation_115.rs`**: `#![forbid(unsafe_code)]` differential test reading every row of `vectors.jsonl` and cross-checking both `TwinA` and `TwinB` return tags, post-state (`max_watermark`, `seal_marker`, `boundary_digest`), reports, and ordered callee events.

## Mutation Controls

- **20/20 surgical GNU-`objdump`-verified ELF mutants (`M01..M20`)**: spanning `0x27606d0`, `0x2760bc0`, and `0x27605d0`; every single mutant is verified with GNU `objdump` (`objdump_verified=20/20`), executes cleanly to normal `ret` (`fault_kills=0`), and is killed purely semantically.
- **12/12 isolated temp-copy Rust mutants (`R01..R12`)**: applied to `src/node115-abci/src/hash_signature_tracker/record_vote.rs` in an isolated temporary directory without modifying tracked files; every mutant fails `tracker_record_vote_emulation_115` with `rc=101` and `"test result: FAILED."`.

## Reproduce

```sh
export PATH="/opt/homebrew/opt/binutils/bin:$PATH"
p=research/work-items/RE-009-i3923-tracker-record-vote-emulation-115
python3 -Bu "$p/verify.py" --check | diff -u "$p/offline.log" -
python3 -O "$p/verify.py" --check  # must exit non-zero (-O guard)
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
cargo test --manifest-path src/node115-abci/Cargo.toml --offline --locked
cargo test --manifest-path src/node115-abci/Cargo.toml --offline --locked --release
cargo clippy --manifest-path src/node115-abci/Cargo.toml --offline --locked --no-deps --all-targets
cargo doc --manifest-path src/node115-abci/Cargo.toml --offline --locked --no-deps
CARGO_TARGET_DIR=/tmp/hl-node-check-target cargo check --manifest-path src/hl-node/Cargo.toml --offline --locked
```
