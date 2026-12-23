# RE-004: Wave-20 fp-l1 census: complete-FDE byte matches for reconstructed node #115 `l1` code

- Component IDs: `orderbook`, `assets` (first-party), plus sysroot-tagged `rust-core` / `rust-alloc`
  instantiations made by the reconstructed `l1` code (research allocation `orderbook` / `assets`)
- Target: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`,
  SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit: `main @ a9158912b` (Wave 19, 58,123 registered windows)
- Claim status: observation (byte comparison) for the listed windows; inferred
  names/types are labelled as inferences below
- Bucket work list: `work/wave20/fp-l1.json` (976 uncovered complete `.eh_frame`
  `.text` FDEs, 2,164,855 B, heuristic lead = most-referenced `l1/src/**` panic
  `Location`)
- Window prefix: `node115-w20-fp-l1-`

## Bounded question

Which uncovered complete FDEs whose panic `Location` leads point at node #115 `l1`
(`books.rs`, `spot_meta.rs`, `dex_registry`, `qtys`, `asset`, `exchange`, ...) can be
reproduced byte-for-byte (relocation-qualified) from independently authored Rust
built with the established node toolchain?

## Result

**16 windows / 3,991 B, all complete FDEs, 0 non-relocation differences,
3,582 / 3,991 B (89.75%) raw-equal, 12 unique compiled bodies.**

| Kind | Windows | Bytes |
|---|---:|---:|
| First-party reconstruction (`source_kind: first-party rebuild`) | 12 | 2,539 |
| Sysroot generic instantiated by reconstructed `l1` code (`dependency: rust-core`) | 3 | 1,140 |
| Sysroot generic instantiated by reconstructed `l1` code (`dependency: rust-alloc`) | 1 | 312 |

Denominators: 16 / 976 work-list FDEs (1.64%); 3,991 / 2,164,855 work-list bytes
(0.18%). This is a selected-window count, not a function census of `l1`.

### Per-family breakdown

| Target FDE(s) | Size | Reconstruction (harness path) | Lead / evidence |
|---|---:|---|---|
| `0x22e7590`, `0x5af06d0` (`+0x3ad8` books), `0x5af0640` (`+0x4648` books) | 3 x 138 | `books_cursor`: `Books::books.get(idx).unwrap()` cursor constructor with an empty pending `Vec` (`l1/src/lib.rs`) | `books.rs:19:47` |
| `0x2c6ecb0` (layout A), `0x2c6edc0` (layout B) | 2 x 261 | `ExA/ExB::ctx`: spot (`books[i]`, `books.rs:14:16`) vs perp (`perp_book(asset)` + `clearinghouses.get(asset / 10_000).ok_or(UnknownPdi = 0x156).unwrap()`) book-context dispatch (`l1/src/dex.rs`) | `books.rs:14:16`, `clearinghouses.rs:11:29`; callee `0x276e1a0/0x276e0d0` already registered by RE-007 |
| `0x3c49700` | 190 | `spot_token_name`: token 0 -> `"USDC"`, else clone `token_infos[t].name` (`TokenInfo` 0x158 B) | `spot_meta.rs:119:33` |
| `0x2c579f0`, `0x55ccf60`, `0x55cd070` | 3 x 270 | `SpotMetaB::revoke_freeze`: `token_infos.get_mut(t).unwrap()`; error `0xee("cannot revoke token freeze privilege when there are frozen users")` when the frozen-user `BTreeSet<[u8; 20]>` is non-empty; then `freeze = None` (`l1/src/spot.rs`) | `spot_meta.rs:125:37`; `.rodata` string at `0x7bc344` |
| `0x29dfea0` | 94 | closure `|acc, u| acc + ex.user_ntl(*u)` with the `Ntl` alerting saturating `Add` (`checked_add`, else `#[track_caller]` alert sink then `saturating_add`) (`l1/src/dex.rs`, `l1/src/qtys.rs`) | `qtys/impl_ntl.rs:682:1` |
| `0x4482740` | 233 | `Ledger::move_excess`: `excess = amount.saturating_sub(b)` (0 -> `0x5e`), exported `balance(user)`, `i64::try_from(amount).unwrap()`, `0x34` when short, exported `debit`, local credit/settle calls (`l1/src/xfer.rs`) | `qtys/mod.rs:847:1` |
| `0x4482830` | 276 | `LedgerB::release_excess`: as above against a floor at `+0x4c0` (0 -> `0x5f`), then `open (+0x4a8) -= excess` with the signed alerting `SNtl` `Sub` | `qtys/mod.rs:847:1`, `qtys/impl_ntl.rs:70:1` |
| `0x294d730`, `0x5440250` (`+0x3ad8`), `0x543fb50` (`+0x4648`) | 3 x 380 | `Map::try_fold` for `reqs.iter().map(closure).collect::<Result<Vec<(usize, u64)>, L1Err>>()`; closure: kind != 1 -> `0x62`; spot `books[asset]` BBO; `bid == 0 | ask == 0 | bid.midpoint(ask) == 0` -> `0x196(wire_asset_id)`; `mid.max(px).checked_mul(sz)` with `>= i64::MAX` -> `0x6d` (`l1/src/notional.rs`) | `books.rs:14:16`; tagged `rust-core` |
| `0x5acc8c0` | 312 | `Vec::from_iter((a..b).map(move |i| self.pdi * 10_000 + i))` (`l1/src/pdi.rs`) | `asset/pdi.rs:32:14`; tagged `rust-alloc` |

Types, field names and helper names are inferences from layouts/offsets,
`.rodata` strings and panic `Location`s; error discriminants (`0x34`, `0x5e`,
`0x5f`, `0x62`, `0x6d`, `0xee`, `0x155`, `0x156`, `0x196`, `Ok`-niche `0x1a2`)
are observed byte values. Out-of-line callee bodies are placeholders: only their
call boundary (signature, direct vs GOT call, exported vs local) is modelled.

## Reproduce

```sh
# harness (offline, locked); RUSTFLAGS only retains the post-ThinLTO objects
cd research/work-items/RE-004-node115-wave20-fp-l1-census/harness
CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR=../../../../work/target/w20-fp-l1 RUSTFLAGS='-C save-temps' \
  cargo +1.95.0 build --release --target x86_64-unknown-linux-gnu --offline --locked
cd -
# regenerate windows.json + bodies.bin from the post-LTO objects
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-004-node115-wave20-fp-l1-census/census.py \
  --generate work/target/w20-fp-l1/x86_64-unknown-linux-gnu/release/deps
# verify (add --rebuild to rebuild the harness into a temp dir and require every body)
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-004-node115-wave20-fp-l1-census/census.py --verify
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_wave20_fp_l1_115 -v
(cd research/work-items/RE-004-node115-wave20-fp-l1-census && sha256sum -c MANIFEST.sha256)
```

Toolchain: `rustc 1.95.0 (59807616e 2026-04-14)`, workspace
`opt-level = 3`, `overflow-checks = true`, `lto = "thin"` (rlibs + bin), locked
`tikv-jemallocator = 0.6.0` (`tikv-jemalloc-sys 0.6.1+5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7`,
the same jemalloc build string the target carries) and `indexmap = 2.5.0`
(licenses in `licenses.json`). Same profile as RE-001 ws-thinlto-wave1 / RE-002
wave19 precedents, plus one per-package setting:
`[profile.release.package.hl_w20_fpl1_l1] codegen-units = 256`.

## Implementation notes and modelling devices (assumptions)

- **Codegen-unit structure.** Node #115 calls same-crate helpers directly
  (cross-CGU hidden symbols) and exported functions through the GOT
  (`call [rip+...]`). The harness reproduces this with `pub(crate)` helpers whose
  address is taken by an `#[inline(never)]` anchor (direct calls, no IPO
  signature rewriting) and `pub` exported functions (GOT calls). `codegen-units =
  256` for the `l1` harness crate gives one CGU per module (explicit count
  disables small-CGU merging); with the default the partition of this small
  crate changed as code was added and broke the `try_fold` matches. No
  `relocation-model` override is used (an early `-C relocation-model=pie`
  attempt made cross-crate calls direct and was dropped).
- **Error envelope.** `err::L1Err` is a 0x70-byte, 16-aligned `u16`-tagged enum
  whose last discriminant is `0x1a1` (so `Result<_, L1Err>::Ok` = `0x1a2`, as
  observed) with heap-owning payload variants, so its drop glue is a large,
  possibly-unwinding, locally instantiated `drop_in_place` called directly, as in
  the target. An explicit `Drop` impl was rejected because it is always exported
  (GOT call).
- **Out-of-line std internals.** Where node #115 keeps std internals out of
  line because they have many callers (`BTreeSet<[u8; 20]>` `IntoIter::dying_next`
  for `0x2c579f0`; `Map::try_fold` for `0x543fb50`), the harness adds extra users
  (`spot::consume_set*`, `spot::drop_*`, `notional::spot_notionals_t543fb50_dup`,
  `pdi::asset_ids2`). These only change inlining of the shared callee; the
  compared bodies are the reconstructed functions themselves.
- `ext` crate: out-of-crate `#[track_caller]` alert sink (`qty_alert`, GOT call
  with `(kind, &'static Location)`, matching the `0x4524e40` call shape) and
  separate-crate accessors used by experiments.

## Negative controls

- `tests/test_wave20_fp_l1_115.py::test_corrupted_body_fails`: flipping one
  non-relocation byte of a committed body (with digests re-signed) makes
  `census.verify` raise.
- `test_shifted_window_fails`: moving a window start by one byte fails the
  complete-FDE gate.
- The verifier rejects any window that is not an exact `fde_extents()` FDE,
  overlaps `research/byte-windows.json`, has a body/target digest mismatch, a
  relocation-unqualified compare, fewer than 48 unmasked bytes, or an attribution
  that disagrees with the compiled symbol (first-party vs sysroot `dependency`).

## Negative results (attempted, not matched)

- `0x2a88a20` (202 B, `clearinghouses.rs:11:29` then tail call `0x2a88650`):
  reproduced control flow and the tail call only after moving
  `Clearinghouses::get` out of the caller's CGU; remaining diff is machine
  scheduling of the two `(rdi, rsi)` argument copies (8 variants, best 198 B vs 202 B).
- `0x555d0a0` / `0x555d150` (173 B, `exchange/impl_outcome.rs:355:50`): logic
  reproduced (`kind == 0x25` short-circuit, dirty flag, alert kind 4, zero-address
  SLP check, `BTreeSet<[u8; 20]>::insert`), but the target keeps an extra local
  copy of the address and unmerged `Ok`/`Err` tag stores (7 variants, best 171 B vs 173 B).
- `0x45274c0` (179 B, `spot_meta.rs:590:25`): target keeps a branchy
  `+100_000_000` saturating add that LLVM folds in all 3 tried forms (153-156 B).
- `0x3d1a200` (180 B): `IndexMap<u64, _>::get` (indexmap 2.5.0) - target inlines
  `get_index_of`'s `[]`/`[x]` fast paths with `hash`/`core.get_index_of` out of
  line; the harness either inlines everything or nothing (71/120 B).
- `0x434f580` (220 B, `spot_meta.rs:1206:57`): `10u64.checked_pow(wei - sz)`
  unrolled; last-step `jo`/exponent-check order differs (225 B vs 220 B, 5 forms).
- `0x22b3160` (312 B): same source as matched `0x5acc8c0`; target copy has a
  different register assignment (43 diffs) in 3 expression forms.
- `0x3be28a0` / `0x5a00cc0` (423 B, `perp_meta.rs:163:38/287:28`): structure and
  size reproduced (variant `e`), remaining diffs are the `6 - sz_decimals`
  overflow-compare form (`ja 6` vs `jae 7`) and call-result stack-slot coloring.
- `0x294c250` family (455 B, perp version of the notional `try_fold`): needs the
  real perp arm of `wire_asset_id` (`0x46aae30`), which the target inlines.
- Larger groups surveyed but not attempted: `0x2a83960`/`0x54e0ec0`/`0x54e1040`
  (indexmap/hashbrown entry), `0x4479470`/`0x44881b0`/`0x4485840` (`LazyLock`
  default + `L1Map`), `0x2705070` x3, `0x543ef80` x3 (range-iterator `try_fold`).

## Limitations

- Relocated fields (call targets, `.rodata`/`.data.rel.ro` references, GOT slots)
  are masked by kind/addend only; their targets are not resolved or claimed.
- Placeholder callee bodies are not reconstructions; only the compared FDEs are.
- Window component is the research allocation from the work-list lead; the
  sysroot-tagged windows are not first-party credit.
- No runtime execution; no gate in `docs/PROGRESS.md` is claimed.

## Next question

Can the `0x294c250`-family perp notional `try_fold` (3 x 455 B, plus the
`0x2c36770`/`0x2c43ef0`/`0x2c69b70`/`0x2c31910` siblings) be matched once
`wire_asset_id` (`0x46aae30`) is reconstructed so its perp arm inlines as in the target?

## Offline rebuild (2026-12-22)

The harness lockfile wanted registry indexmap 2.5.0, hashbrown 0.14.5 and equivalent 1.0.3, which no checkout vendored, so `census.py --verify --rebuild` failed offline. Those three crates are now vendored under `src/node115-assets/vendor` (crates.io archives whose sha256 equals the lockfile checksums), and the harness patches every registry crate to a vendored copy. The offline rebuild passes with the same 3582/3991 raw-equal bytes (offline.log). Operand content: the operand-content audit (tools/operand_audit_115.py) found invented panic files in 10 of the 11 windows. The four assets windows now report the locations node 115 has: l1/src/qtys/impl_ntl.rs:682:1 (Ntl addition, 0x29dfea0) and :70:1 (signed Ntl subtraction, 0x4482830), l1/src/qtys/mod.rs:847:1 (u64 to i64 conversion, 0x4482740 and 0x4482830) and l1/src/spot_meta.rs:119:33 (token lookup, 0x3c49700), in harness files named after the node files whose other lines are not recovered (lines set by padding). The census rebuild gives the same 3582/3991 raw-equal bytes (offline.log). Still open: the six orderbook windows (0x294d730, 0x543fb50, 0x5440250, 0x22e7590, 0x2c6ecb0, 0x2c6edc0) name notional.rs, dex.rs or lib.rs where node 115 has l1/src/books.rs:14:16 or :19:47.

Follow-up (2026-12-22): tools/panic_locations_115.py reads every Location that #115 loads in the windows. 0x5acc8c0 (asset-id collect) loads l1/src/asset/pdi.rs:32:14, which the operand audit did not reach; PerpDexInfo now builds ids with asset::pdi::encode on that line (the B and C company variants keep their own expressions). All six first-party locations of the assets windows are covered; the orderbook windows still lack l1/src/books.rs:14:16 and :19:47 and l1/src/dex_registry/clearinghouses.rs:11:29 (offline.log).
