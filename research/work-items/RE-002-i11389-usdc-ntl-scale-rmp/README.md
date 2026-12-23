# RE-002 (11389): rmp-serde field writer for the clearinghouse key usdc_ntl_scale

Linux x86-64 node 115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only: no captured binary was run and nothing touched the network.

## Result

One complete `.eh_frame` `.text` FDE, **0x44f8610, 215 B (195 B raw-equal)**, matches the
`<rmp_serde::encode::Compound<W, C> as SerializeStruct>::serialize_field` instance built by rustc 1.95.0 for a
field that serializes as the tuple struct `UsdcNtlScaleSerde(f64, u64)` with the integer 0, in every byte outside
4-byte relocation fields (59 of 59 instructions equal in place). The relocation fields stay masked; none were filled
from the target. The window is newly registered (id `node115-i11389-usdc-ntl-scale-44f8610`, shard
`research/byte-windows/vendored-p18-usdc-ntl-scale-rmp.json`), component `risk`, tagged
`dependency: vendored-crates` / `vendored-crates:rmp-serde`: generic rmp-serde code instantiated for a first-party
type, not first-party credit.

**Method, stated plainly:** the build does not use unmodified crates. Like RE-007-risk-borrowed-f64, it uses the
rmp 0.8.14 and rmp-serde 1.3.0 copies that `RE-007-risk-settled-rmp/prepare.py` writes to `work/sr8-vendor`, with
two inline hints changed (`write_f64` `[inline(always)]`, `Serializer::serialize_newtype_struct` `[inline(never)]`).
With unmodified crates the writer calls `write_f64` directly and comes out 186 B (control 1). Why node 115 has
`serialize_f64` out of line with `write_f64` inlined (0x4199450, 486 B) is not known; the hint reproduces it.

## Observations

- Node 115 0x44f8610 has one direct caller, 0x448204a in 0x4481b40 (1,582 B), which writes the keys meta,
  user_states, user_to_state, users_with_positions, check_all_users_for_liquidatables, asset_to_oi_szi,
  open_order_tracker, user_to_data, oracle, total_net_deposit, total_non_bridge_deposit inline (the perp
  clearinghouse state; reader type `Clearinghouse` in
  `research/work-items/RE-008-node115-vendored-p02-decoders/harness/l/src/oracle_hip3.rs`) and passes the f64 at
  +0x4e0 in xmm0.
- The writer tests the struct-map flag (+0xb), writes the 14-byte key `usdc_ntl_scale` through rmp `write_str`, a
  2-element array header, the f64 through `serialize_f64` (0x4199450) and the constant 0 through rmp
  `write_uint` (`xor edx,edx`). The label key is read from the target bytes by `census.py`.
- Callees equal outside relocations: `write_str` 0x41c6110, `write_array_len` 0x3d50270, `serialize_f64` 0x4199450
  (118/118 instructions; registered by RE-007-risk-borrowed-f64, not credited here). `write_uint` 0x3d517e0 differs in
  length (`census.json`).

## Build settings that decide the bytes (logged in `offline.log`)

- The second element is a plain integer. As a derive newtype (`Token(u64)`) the value is materialized on the stack
  and written through `serialize_newtype_struct`: 241 B (control 2). The real type of the 0 is unknown.
- The field must sit behind enough fallible fields that its call site is cold; with the six `Option<u64>` fields
  before it removed the writer is inlined (control 3). Build device for this small harness.
- codegen-units 8, ThinLTO, opt-level 3, overflow checks, `rmp_serde::to_vec_named`, jemalloc, CARGO_INCREMENTAL=0.

## Reproduce

Rust 1.95.0, Python 3.11+, the offline crate cache with the crates locked in `harness/Cargo.lock`.

```sh
p=research/work-items/RE-002-i11389-usdc-ntl-scale-rmp
(cd $p && sha256sum -c MANIFEST.sha256)
python3 -B $p/census.py --verify
test -d work/sr8-vendor || python3 research/work-items/RE-007-risk-settled-rmp/prepare.py
CARGO_TARGET_DIR="$TMPDIR/us" python3 -B $p/census.py --verify --rebuild
python3 tools/run_tests.py --only tests/test_i11389_usdc_ntl_scale_rmp_115.py
```
