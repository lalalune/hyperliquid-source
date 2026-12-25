# RE-002 (11389): rmp-serde field writer for usdc_ntl_scale with an out-of-line value serializer

Linux x86-64 node 115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only: no captured binary was run and nothing touched the network.

## Result

Three complete `.eh_frame` `.text` FDEs of one shape, **0x282edc0, 0x44f8980 and 0x5b6a670, 197 B each (591 B,
556 B raw-equal)**, match one `<rmp_serde::encode::Compound<W, C> as SerializeStruct>::serialize_field` instance
built by rustc 1.95.0 in every byte outside the three 4-byte PLT32 fields (one tail jump, two calls to
`RawVecInner::reserve::do_reserve_and_handle`). The relocation fields stay masked; none were filled from the target.
All three windows are newly registered (prefix `node115-p04-usdc-ntl-field-`), component `risk`, tagged
`dependency: vendored-crates` / `vendored-crates:rmp-serde`: generic rmp-serde code instantiated for a first-party
field, not first-party credit.

The crates are the unmodified repository vendor trees (rmp-serde 1.3.0, rmp 0.8.14, serde 1.0.229); no inline hint
was changed. The neighbouring struct fields and the `filler` module are stand-ins (see Build context).

## Observations

- Each FDE has one direct caller: 0x27500ae in 0x274fba0, 0x44818ea in 0x4481380 and 0x5aec6fe in 0x5aec1f0. All
  three callers write the perp clearinghouse keys (users_with_positions, check_all_users_for_liquidatables,
  asset_to_oi_szi, open_order_tracker, oracle, total_net_deposit, total_non_bridge_deposit, ...) and pass a pointer
  to the field (0x4481380: `lea rdx,[r15+0x4e0]`) with the serializer in rsi.
- The writer tests `is_named` at serializer +0x1b (rmp-serde `Serializer<Vec<u8>, C>`: the Vec at +0..+0x18, depth
  at +0x18, `RuntimeConfig` at +0x1a), writes the fixstr marker 0xae and the 14 key bytes `usdc_ntl_scale` inline
  (two overlapping 8-byte stores), and tail-jumps to the value serializer: 0x25de4b0, 0x46a6b50 and 0x50bec50
  (296 B each; 0x46a6b50 is registered by RE-001-node115-usdc-scale-rmp, the other two as its exact copies).
- After the marker store the target keeps the Vec capacity in r8 and does not reload it (`sub r8,rsi`).
- `census.json` lists the callees: `do_reserve_and_handle` is equal outside relocations at all three sites
  (0x231e050, 0x43bd910, 0x5963a10; not credited here). The value serializer of this build is 295 B against 296 B
  in the target ("different length"), so this build does not reproduce that body and claims nothing for it.

## Build context (what decides the bytes; logged in `offline.log`)

- The value type has a hand-written `Serialize` (`Scale(f64)` writing `UsdcNtlScaleSerde(self.0, 0)`), kept in its
  own module of a library crate with no inline hint. During the search, `#[inline(never)]` in the library gave the
  instance default visibility and a GOT tail jump (198 B), and a binary-crate build promoted the argument to an
  f64 in xmm0 (219 B); these two are search observations, not committed controls.
- The code must sit in a library crate with enough other serde code that the field writer does not share a
  codegen unit with the struct serializer. `controls.py` control 1 removes the stand-in `filler` module (24 small
  derive structs serialized through rmp-serde): the writer then reloads the capacity after the marker store and
  is 194 B. With the filler it is 197 B (control 0). The real neighbouring code in node 115 is unknown; the filler
  is a build-context device.
- rustc 1.95.0, opt-level 3, overflow checks, ThinLTO, codegen-units 64, edition 2021, the jemalloc shim of
  RE-002-node115-deps-wave-alloy-serde, an owned `rmp_serde::Serializer::new(Vec::new()).with_struct_map()`.

## Unknowns

The real Rust names of the value type and of the struct, the neighbouring field types, and why the 296-B value
serializer differs from the 295 B of this build.

## Reproduce

Rust 1.95.0, Python 3.11+, the offline crate cache with the crates locked in `harness/Cargo.lock`.

```sh
p=research/work-items/RE-002-p04-usdc-ntl-field-rmp
(cd $p && sha256sum -c MANIFEST.sha256)
python3 -B $p/census.py --verify
CARGO_TARGET_DIR="$TMPDIR/pk" python3 -B $p/census.py --verify --rebuild
CARGO_TARGET_DIR="$TMPDIR/pkc" python3 -B $p/controls.py
python3 tools/run_tests.py --only tests/test_p04_usdc_ntl_field_rmp_115.py
```
