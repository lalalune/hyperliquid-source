# RE-006 #3915 — Orderbook `0x242cd80..0x242ce68` (`drop_in_place::<Decision>`, 232 B)

Clean-room MIT Rust reconstruction and zero-peeking ELF relocation verification for Linux x86-64 **Hyperliquid `hl-node` #115**:

- **Target binary:** `artifacts/node/115/hl-node`
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component / Issue:** `orderbook` (`#3915`)
- **Window ID:** `node115-fp-orderbook-decision-drop-242cd80`
- **FDE bounds (`.eh_frame`):** `0x242cd80..0x242ce68` (`232 B`, `lsda = None`)

## Static Binary Evidence

1. **Direct caller in the central orderbook matching loop:**
   - Caller FDE: `0x23f0a80..0x23f5453` (`18,899 B`, `orderbook`)
   - Call site: `0x23f51d8` — `48 8d bc 24 40 09 00 00` (`lea rdi, [rsp+0x940]`) followed by `e8 a3 7b 03 00` (`call 0x242cd80`), invoked on the stack-allocated `Decision` drop path.
2. **Recovered layout & drop order (`0x2b8` bytes total):**
   - `Decision.failed: Option<Reject>` declared first (dropped first), placed at `+0x288` (`None` encoded at `0x8000_0000_0000_001b`, 26 fieldless variants at `0x8000_0000_0000_0000..=0x8000_0000_0000_001a`, `Message(String, u64)` frees heap buffer when `cap != 0` and `< 0x8000_0000_0000_0000`).
   - `Decision.fill: Option<Fill>` declared second (dropped second), placed at `+0x000` (`None` discriminant `2` via `Leg.position: Option<i64>` at `+0x000`).
   - `Fill` (`0x288` bytes): `[Leg; 2]` (`0x250` bytes) + `[u64; 7]` (`0x38` bytes).
   - Each wide `Leg` (`0x128` bytes, compared to the `0x120`-byte narrow leg in `RE-006-i3915-inlinedmaker`):
     - `+0x00`: `position: Option<i64>`
     - `+0x38`: `detail: Option<Detail>` (`Kind` `#[repr(u64)]` tag `0|1` -> `None == 2`; `rows: UnsafeCell<Option<Vec<[u64; 4]>>>` at `+0x60`)
     - `+0xc0`: `builder: Option<Builder>` (`rows: Vec<[u64; 4]>` at `+0xc0`, dropped before `detail`)
3. **Zero-peeking relocation placement (`5/5` resolved, `0` surviving):**
   - All 5 relocation sites (`+0x33`, `+0x66`, `+0x93`, `+0xba`, `+0xe0`) are 4-byte `R_X86_64_REX_GOTPCRELX` (`42`, addend `-4`) references to `_rjem_sdallocx`.
   - `verify.py` resolves the unique `.got` slot (`0x64df4a0`) strictly from `.rela.dyn` `R_X86_64_RELATIVE` entries pointing to the already-registered window `node115-native-w3-tls-0320` (`0x635de30`), without reading target `.text`.

## Verification Results

- **Crate safety:** `#![forbid(unsafe_code)]`, `edition = "2021"`, `tikv-jemallocator =0.6.0` (vendored offline via `[patch.crates-io]`), `profile.release` (`opt-level = 3`, `lto = "thin"`, `codegen-units = 16`, `overflow-checks = true`), `rustc 1.95.0 (59807616e 2026-04-14)`.
- **Determinism:** Two fresh isolated builds (`CARGO_TARGET_DIR`, `CARGO_HOME`, `CARGO_INCREMENTAL=0`) produce byte-identical unplaced `bodies.bin` and identical SHT_RELA records.
- **Byte comparison (`byte_progress.compare`):**
  - Unplaced (`bodies.bin`): `212 / 232 B` raw-equal, `212 / 212 B` outside relocations (`0` non-relocation diffs), `relocation_qualified = True`.
  - Placed (`placed.bin`): **`232 / 232 B` (`100.00%` raw-equal)**, `0` surviving relocations (`surviving_relocations = []`).
- **Controls:**
  - `cargo +1.95.0 test --offline --locked`: `3/3` PASS (`layout_matches_node115_offsets`, `drop_all_combinations_safely`, `drop_zero_capacity_vecs_and_strings`).
  - Source negative control (`--cfg ctl_narrow_leg`, shrinking `Leg` from `0x128` to `0x120`): rejected (`len=232 B vs 232 B, placed byte diffs=12`).
  - `11` fail-closed mutation controls (opcode flip, placed reloc flip, target byte flip, truncate, pad, missing reloc, shifted reloc, wrong GOT slot, dirty unplaced slot, wrong symbol, corrupted caller site): all `11/11` rejected.

## Reproduce

```sh
# Offline verification against committed bodies.bin / placed.bin / records.json:
python3 -B -O research/work-items/RE-006-i3915-decision-drop-242cd80/verify.py
(cd research/work-items/RE-006-i3915-decision-drop-242cd80 && sha256sum -c MANIFEST.sha256)
python3 -B -O -m unittest -v tests/test_orderbook_i3915_decision_drop_242cd80_115.py

# Full deterministic double-rebuild + source negative control + cargo test (requires rustc +1.95.0):
python3 -B -O research/work-items/RE-006-i3915-decision-drop-242cd80/verify.py --rebuild
```
