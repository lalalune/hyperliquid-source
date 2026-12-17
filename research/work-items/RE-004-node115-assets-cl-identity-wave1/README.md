# RE-004: assets identity wave 1 -- perp name lookup, trigger-price grid conversion and per-asset queue table of node #115

- Component ID: `assets` (acceptance issue 3908). No other component is claimed; no gate is requested or changed.
- Target: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`,
  SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit: `main @ bc8975ae1` (76,963 registered windows; `assets` 242 windows / 50,791 B before this packet)
- Claim status: observation (byte comparison) for the three windows; every type, field, variant and
  function name is an inference.
- Window prefix: `node115-cl-assets-w1-`; work list `targets.json` (three complete `.eh_frame` `.text` FDEs).

## Bounded question

Can the uncovered complete FDEs `0x421a8b0`, `0x25da0b0` and `0x3dafb40`, whose panic `Location`s point at
`l1/src/asset/pdi.rs:32` and `l1/src/perp_meta.rs:163/287`, be reproduced byte for byte (relocation-qualified)
from independently authored Rust built with the established node toolchain?

## Result

**3 windows / 951 B, all complete FDEs, 0 non-relocation differences, 859 / 951 B (90.33%) raw-equal,
3 unique compiled bodies.** The remaining 92 B are the four-byte fields named by the harness objects' own
relocation rows (PC32 / PLT32 / GOTPCREL), masked by `tools/byte_progress.py::compare`; no other normalization.

| Window | Bytes | Raw-equal | Kind | Reconstruction | Lead / evidence |
|---|---:|---:|---|---|---|
| `0x421a8b0..0x421a9cc` | 284 | 248 | first-party rebuild | `perp_names::name_to_asset`: scan the perp universe, compute `pdi * 10_000 + i` for each row (overflow-checked), return it for the row whose name equals the argument; otherwise error tag `0x68` carrying an owned copy of the name | `asset/pdi.rs:32` (mul/add overflow panics), `cmp` of lengths then `bcmp`, `mov word [rdi], 0x68`, `Ok` niche `0x1a2` |
| `0x25da0b0..0x25da1fa` | 330 | 314 | first-party rebuild | `wire_px::to_grid_order_type`: a 16-byte order type is converted to a same-shaped value; the priced variant's `u64` is divided by `10^(8 - px_decimals)` with `px_decimals = 6 - sz_decimals` of the asset's universe row; zero quotient, non-zero remainder or unrepresentable unit give error tag `0x69` | `perp_meta.rs:163` (`Option::unwrap` of the row lookup), `perp_meta.rs:287` (`6 - sz_decimals` subtract overflow), `mov r10w, 0x69` |
| `0x3dafb40..0x3dafc91` | 337 | 297 | sysroot-crate rebuild, `dependency: rust-alloc` | `Vec::from_iter` of `(start..end).map(\|i\| pdi * 10_000 + i).map(\|asset\| (asset, VecDeque::new()))` (0x28-byte rows `{asset, 0, 8, 0, 0}`), instantiated by `queues::PerpMeta::empty_queues` | `asset/pdi.rs:32`; `alloc` generic, counted as dependency code and not as first-party reconstruction |

First-party: 2 windows / 614 B (562 raw-equal). Dependency-tagged (`rust-alloc`): 1 window / 337 B (297 raw-equal).
None of the three bodies is raw-equal over its full length (each contains call/data relocations), so all three
are relocation-qualified windows.

Observed layout facts the sources depend on (`harness/l1/src`):

- `PerpMeta`: universe `Vec` at +0x00 (rows 0x20 B: name `String` at +0x00, `sz_decimals` at +0x1d), `pdi` at +0x50.
- Error envelope: 0x70 B, `u16` tag, `Ok` niche `0x1a2` (as in the earlier RE-004 packets).
- Order type: tag byte at +0x09 (`2` = one-byte variant stored at +0x00; `0/1` = priced variant with the price at
  +0x00 and a flag at +0x08). The target rebuilds the one-byte variant from its byte alone and reads the flag before
  the price; the source therefore converts between two distinct same-shaped types and declares the flag first.
- `0x3dafb40` has an abort edge in its cleanup path, i.e. the row's destructor can unwind. The harness models
  this with an element type whose `Drop` calls an opaque function of another crate (`Queued`); the element type
  itself is **not** recovered and nothing beyond "0x28-byte row with an empty-deque image and a possibly unwinding
  destructor" is claimed.

Out-of-line callees are placeholders; only their call boundary is modelled. The comparison masks call
displacements, so it does not show which callee a rebuilt call resolves to.

## Negative results and near misses (kept for the next attempt)

- `0x25da0b0`, rejected source forms (size in bytes vs 330): six forms with one type for input and output
  313-337 (the one-byte variant is then copied as a whole value); two distinct types with a `grid_px` helper
  returning `Option` 324; `match` returning `Ok`/`Err` per arm 311-313; `?` on `ok_or(L1Err::BadPx)` 380+
  (materializes and drops an error temporary); the matching form with the price declared before the flag 332
  (the target loads `[rsi+8]` before `[rsi]`).
- `0x421a8b0`: `row.name == name` gives 284 B with three non-relocation differences (operand order of the
  compare); two other loop forms give 287 B. `name == row.name` inside an `enumerate()` loop that computes the
  asset id before the comparison matches.
- `0x2a91740` (423 B, `pdi.rs:32` + `perp_meta.rs:163`), `0x3be28a0` / `0x5a00cc0` (423 B), `0x421b2e0`
  (331 B), `0x420adb0` (409 B), `0x37bfc90` (518 B), `0x2eddfa0` (519 B) and the 435/436-byte `from_iter` family
  (`0x234b760`, `0x236a120`, `0x5b72670`, `0x5b93f40`, `0x5b94100`, `0x5b9a9e0`) were inspected and not
  reproduced in this packet; they remain uncovered.

## Reproduce

```sh
cd research/work-items/RE-004-node115-assets-cl-identity-wave1/harness
CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR=../../../../work/target/cl-assets-w1 RUSTFLAGS='-C save-temps' \
  cargo +1.95.0 build --release --target x86_64-unknown-linux-gnu --offline --locked
cd -
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-004-node115-assets-cl-identity-wave1/census.py \
  --generate work/target/cl-assets-w1/x86_64-unknown-linux-gnu/release/deps
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-004-node115-assets-cl-identity-wave1/census.py --verify
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_assets_cl_identity_wave1_115 -v
(cd research/work-items/RE-004-node115-assets-cl-identity-wave1 && sha256sum -c MANIFEST.sha256)
```

`census.py --verify` re-derives every window from `bodies.bin` and the target only (complete-FDE check, registry
overlap check, digest pins, relocation-masked comparison); `--verify --rebuild` additionally rebuilds the harness
offline into a temporary directory and requires every committed body to be reproduced. Nothing from the target is
executed. `register.py` (run from the repository root of a clean checkout) adds the three windows and the evidence
digests to `research/byte-windows.json` and the window counts to `research/progress.json`; it changes no gate.

Toolchain and profile: `rustc 1.95.0 (59807616e 2026-04-14)`, `opt-level=3`, `overflow-checks=true`,
`lto="thin"`, workspace rlibs + bin with `tikv-jemallocator =0.6.0` as global allocator; `RUSTFLAGS="-C save-temps"`
only retains the post-ThinLTO objects. Third-party crates of the harness graph are listed in `licenses.json`
(build-only; no third-party body is registered by this packet).

## Limits

- Selected-window evidence only: 3 FDEs of the `assets` component. This is not a function census, not behavioural
  equivalence of callers/callees and not whole-crate identity; the `identity` gate stays false.
- The harness is an evidence harness inside this packet, not a product crate; types are layout models.
