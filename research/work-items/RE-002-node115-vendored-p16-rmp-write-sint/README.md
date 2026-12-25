# RE-002 #11389: rmp write_sint::<&mut FallibleWriter> of node #115 (0x3d50670)

**Result.** One complete function of node #115, 0x3d50670..0x3d50f18 (2,216 bytes, 2,153 equal without masking), equals the
function rustc 1.95.0 emits for `rmp::encode::sint::write_sint::<&mut rmp_serde::encode::FallibleWriter>` when the committed
[sv1 census harness](../RE-002-node115-thinlto-std-vendor-census/sv1/) is built with **rmp 0.8.14** locked instead of 0.8.15 and the
harness package at 2 codegen units. All 23 relocation fields resolve to the bound #115 addresses, the unwind program is equal and
there is no exception table. `offline.log` holds the commands and outputs.

Owner: rmp 0.8.14 (MIT), reached through rmp-serde 1.3.0 `Serializer<&mut FallibleWriter>`; dependency tag `vendored-crates`,
component `foundation` (as for the sibling `write_uint` 0x3d517e0). 22 call sites in #115, e.g. the pma field writer 0x37bc690.

## What is shown and what is not

- Observed: equal length, equal bytes outside relocation fields, equal CFI. The callees write_pfix 0x3d51390, write_u8 0x3d51a60,
  write_u16/u32/u64 0x3d51d10/0x3d51f40/0x3d520d0, RawVecInner::try_reserve 0x43bd640 and finish_grow 0x43bd550 have equal built
  bodies. `do_reserve_and_handle` 0x43bd910 is bound by its place in the caller only (127 bytes built, 142 in the node).
- The codegen-unit count is a build device, not a claim about how the node was built. With the unchanged sv1 lock (rmp 0.8.15)
  the same harness gives 2,226 bytes at 2, 4 and 5 units and 2,203 at 8 (negative control in `offline.log`), so the rmp release
  matters for this body. Which crate of the node instantiates it is not determined.

## Reproduce

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-vendored-p16-rmp-write-sint/sv1-rmp0814/Cargo.toml
python3 -B research/work-items/RE-002-node115-vendored-p16-rmp-write-sint/verify.py --rebuild --controls
python3 -B research/work-items/RE-002-node115-vendored-p16-rmp-write-sint/verify.py
(cd research/work-items/RE-002-node115-vendored-p16-rmp-write-sint && sha256sum -c MANIFEST.sha256)
```

`verify.py` is the comparator of [RE-002-node115-thinlto-std-vendor-census-units](../RE-002-node115-thinlto-std-vendor-census-units/),
unchanged; `cases.json` names the build and the bindings. `sv1-rmp0814/` is the sv1 harness with only `Cargo.lock` changed
(rmp 0.8.15 to 0.8.14, which adds byteorder and paste). Builds go to `$HLM_TARGET` (default `work/hlm-target`).
