# RE-007: three node #115 `dex_registry/clearinghouses.rs` functions rebuilt byte-for-byte under relocation masks

- Component ID: `dex-registry` (acceptance issue #3920; `identity` gate stays open)
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (105,896,032 bytes)
- Source commit / reference commit: harness `src/dex-registry/identity/clearinghouses_names/` (this commit); no upstream source used
- Claim status: observation (byte comparison), inference (source-level names and field meanings)
- Scope included: the three complete `.text` FDEs listed below. Scope excluded: every other function of
  the code unit `0x4469de0..0x446c200`, the callers, and all data.

## Reproduce

```bash
# offline recheck of the recorded bodies against the target (no compiler needed)
python3 research/work-items/RE-007-node115-dex-registry-clearinghouses-identity/verify.py
python3 -m unittest tests.test_dex_registry_clearinghouses_identity_115 -v
# full rebuild: rustc 1.95.0 (59807616e 2026-04-14), offline cargo, ThinLTO, jemalloc
python3 research/work-items/RE-007-node115-dex-registry-clearinghouses-identity/verify.py --rebuild
(cd research/work-items/RE-007-node115-dex-registry-clearinghouses-identity && sha256sum -c MANIFEST.sha256)
```

`--rebuild` runs `cargo +1.95.0 build --release --offline --locked` on `src/dex-registry/identity/clearinghouses_names`
with `RUSTFLAGS="-C save-temps"` (profile: `opt-level = 3`, `lto = "thin"`, `overflow-checks = true`;
global allocator `tikv-jemallocator 0.6.0`) and reads the post-ThinLTO per-module objects. The target
directory defaults to the ignored `work/identity-target/dex-registry` (`IDENTITY_TARGET_DIR` overrides
it). Nothing is executed from the target; no network, keys or captured runtime are involved.

## Evidence

Coordinates are link-time VAs of the PIE image. Each extent is re-derived by `verify.py` from
`.eh_frame_hdr` and the FDE record itself, not from a start-table gap.

| VA range | Bytes | Raw-equal | Relocation fields | Non-relocation differences | Reconstructed function |
| --- | ---: | ---: | ---: | ---: | --- |
| `0x446a860..0x446a8d2` | 114 | 94 | 5 | 0 | `dex_name_error`: builds the owned-message error (`u16` tag `0xf0`) for one of three perp DEX name rejections |
| `0x446aef0..0x446af68` | 120 | 113 | 2 | 0 | `get_by_coin`: takes the text before the first `:` (empty when there is none) and tail-calls `get_by_name` |
| `0x446b170..0x446b2e5` | 373 | 329 | 11 | 0 | `check_one_dex_per_deployer`: rejects a deployer that already owns a live HIP-3 row |
| **Total** | **607** | **536** | **18 (72 B)** | **0** | 3/3 relocation-qualified, 0 raw-equal |

Observations behind the source:

- `0x446a860` indexes a three-entry length table at `.rodata 0x7d35d0` (`0x35, 0x19, 0x30`) and a
  relative offset table at `0x7d35e8`; the entries select `"Perp DEX name must be between 2 and 4
  characters long"` (`0x7d230a`), `"cannot use canonical name"` (`0x7d233f`) and `"Perp DEX name only
  accepts lower case characters"` (`0x7d2358`). The rebuilt `match` produces the same two tables. Its
  only caller is the direct call at `0x446a316` inside `0x4469de0..0x446a859`; the function does not
  return the result pointer in `rax`, which the rebuild reproduces only as a private function.
- `0x446aef0` builds a `CharSearcher` for `':'` (needle `0x3a`, one UTF-8 byte), calls the local
  `CharSearcher::next_match` copy `0x43cd290`, and tail-jumps through GOT slot `0x64e6a68` to
  `0x446af70` (`Clearinghouses::get_by_name`, already registered by RE-007 logic byte matches).
  Callers: `0x2c48ec7`, `0x55ae287`, `0x55b3f87` (GOT slot `0x64e7c60`).
- `0x446b170` walks `0x510`-byte rows; a row is skipped when `+0x378` is `i64::MIN` or the byte at
  `+0x468` is `3`; otherwise the 20 bytes at `[+0x4a0] + 0x70` are compared with the argument as two
  21-byte optional values. On a match it forces the lazily initialized static `0x64f01c0` (`Once`
  state at `0x64f01d8`, initializer `0x1568de0`, value unused here) and returns tag `0xf0` with the
  26-byte message `"can deploy at most one DEX"` (`.rodata 0x7d23a5`); otherwise tag `0x1a2` (`Ok`).
  Callers: direct `0x28db16c`; GOT slot `0x64e7c58` from `0x2c4696a`, `0x4469efa`, `0x55aa86f`, `0x55ab93f`.

## Implementation and comparison

- Rust: `src/dex-registry/identity/clearinghouses_names/l1/src/clearinghouses.rs`, carriers in
  `src/dex-registry/identity/clearinghouses_names/ext/src/lib.rs`, link root `app/src/main.rs`, `Cargo.lock` committed.
  `#![forbid(unsafe_code)]` throughout. Carriers are layout models: only the offsets, sizes and
  discriminants named in their comments are observations.
- Comparison: `tools/byte_progress.py::compare`. The mask is exactly the four-byte fields of the
  relocations rustc emitted for the rebuilt function (`R_X86_64_PC32`, `PLT32`, `GOTPCREL`); no
  relaxation and no other normalization. `records.json` keeps every relocation with its symbol and
  the node #115 destination the same field resolves to; `relocation_targets` shows one destination per
  harness symbol: `_rjem_malloc -> 0x6355830`, `alloc::raw_vec::handle_error -> 0x141e264`,
  `std::sys::sync::once::futex::Once::call -> 0x5c87d50`, `get_by_name -> 0x446af70`, `memcpy ->
  dynamic memcpy`.
- Raw output: `validation.txt`. Rebuilt bytes: `bodies.bin`. Two consecutive `--write` builds produced
  identical `bodies.bin`.
- Negative controls (7/7 rejected): one flipped non-relocation byte, a whole-function mask, a window
  shifted by one byte, a window shortened by one byte, another target digest, a duplicated window,
  an inflated raw-equal count.

## Results and limitations

- 3 windows / 607 B relocation-qualified; 0 raw-equal windows (every function has relocation fields).
- Not matched, no window claimed: `0x446ad60..0x446aee2` (386 B, optional perp DEX index by name with a
  `"spot"` special case). Twelve source shapes rebuilt to 262..276 B; all lack the target's second
  0x70-byte error copy on the path where `get_by_name` is called out of line. The partial inlining of
  `get_by_name` for four-byte names did reproduce.
- Not attempted here: `0x446a8e0` (553 B), `0x446ab10` (583 B), `0x446b620` (529 B), `0x446b840`
  (1,008 B), `0x446bcd0` (253 B), `0x446bdd0` (393 B), `0x446bf60` (666 B), and the 2,681-byte
  registration function `0x4469de0`.
- The relocation fields are masked, so the 72 masked bytes are not byte evidence; destinations are
  recorded but the data they point to (string tables, the lazy static) is not compared.
- The meaning of the byte at `+0x468` and of the forced static is unresolved.
- No gate is requested. Next question: which source shape yields the two-stage error copy in `0x446ad60`?
