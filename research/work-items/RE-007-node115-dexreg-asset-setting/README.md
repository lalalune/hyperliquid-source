# RE-007 #3920 per-dex asset setting lookup (0x449d7f0), matched outside relocation fields

Dex-registry lane, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF virtual addresses in hex.

| Function | Bytes | Equal outside relocation fields | Relocations |
| --- | ---: | ---: | --- |
| 449d7f0..449d94b | 347 | 311/311 (312/347 raw) | calls hash 47172c0, get_index_of 3ed2910; constant 1.0 (3), 32-byte setting {5.0, mode 0} (2 fields); indexmap Location map.rs:762:26; GOT panic_bounds_check |

[verify.py](verify.py) builds [src/main.rs](src/main.rs) twice from clean target
directories with Rust 1.95.0 (ThinLTO, 16 codegen units, jemalloc, indexmap 2.10.0,
hashbrown 0.15.4, chrono 0.4.38), checks that both builds are identical, compares
the function with the target and checks each relocation destination (call FDEs,
GOT slot, constant bytes, the Location file, line and column). Eleven corrupted
inputs are rejected. The raw log is [offline.log](offline.log); the compiled body
is [body.bin](body.bin), the measurements [records.json](records.json).
The crate is the harness of
[RE-007-i3916-resting-fee-rate](../RE-007-i3916-resting-fee-rate) (its resting fee
rate 0x4487fa0 stays in as a company function and is not claimed here) plus
`DexCore::asset_setting`. The run executes no captured binary.

## Observations

* Seven indirect callers through GOT slot 64e6c20: 2913d41, 2c42a2f, 2f185e9,
  50d3b14, 50d4524, 55a2ebf, 55a3d8f. There are no direct callers.
* The argument points to a record whose first field is an `Option<String>`
  (None when the first word is 0x8000000000000000), with an
  `IndexMap<u64, AssetSetting>` at +0x48 and a kind enum at +0x90: the fields the
  resting fee rate reads at +0x378, +0x3c0 and +0x408 of the 0x510-byte per-dex
  record.
* The result is `Option<AssetSetting>` (32 bytes, mode byte at +8, None = 3):
  None when the deployer is None; when the kind holds its second dataless variant
  (niche 0x8000000000000001), the map value for the asset, copied whole, or the
  default {1.0, mode 1, no timestamp}; otherwise the constant {5.0, mode 0,
  no timestamp} copied from a 32-byte .rodata constant (4577c0).

## Inferences

* This is the out-of-line form of the per-asset limit lookup that the resting fee
  rate inlines. The owner is the per-dex registry (same record and map as
  RE-001-i3920-dexreg-asset-settings), so the window is filed under dex-registry.

## Source shapes that the bytes depend on

* `if self.deployer.is_none() { return None; }`. The `self.deployer.as_ref()?;`
  form of the fee packet gives 29 differing bytes here (constant and register
  order of the default path).
* The non-default value is a `const` item, so it is copied as one 32-byte
  constant. A struct literal stores the fields one by one (350 bytes).

## Unknowns

* Real type and field names; the harness names are stand-ins. The callers are
  not identified here.
