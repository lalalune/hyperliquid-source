# RE-007 #3920: the two JSON readers of `RegisterAssetRequest2` in node #115, from source

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The captured binary is read as data and never executed. Reference commit
of main: `6369b26e5e`.

## Result

| #115 function | Bytes | Relocations | Bytes outside relocations, equal | Window |
|---|---:|---:|---:|---|
| `0x1f3dfb0..0x1f3f217` (first image) | 4,711 | 122 | 4,223 of 4,223 | `node115-i3920-register-asset-request2-json-1f3dfb0` |
| `0x4061e10..0x40630c4` (second image) | 4,788 | 123 | 4,296 of 4,296 | `node115-i3920-register-asset-request2-json-4061e10` |

9,499 bytes that no window of `research/catalogue/byte-coverage.json`
touched at the reference commit, and that no README named. Both are
`<&mut serde_json::Deserializer<StrRead>>::deserialize_struct` for the
visitor that `#[derive(Deserialize)]` writes for this declaration:

```rust
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RegisterAssetRequest2 {
    pub coin: New<String>,
    pub sz_decimals: u8,
    pub oracle_px: New<String>,
    pub margin_table_id: New<NonZeroU32>,
    pub margin_mode: MarginMode,
}
```

`New<T>` is a newtype with a derived reader (`src/stand_ins.rs`); the
names of the real newtypes are not known. `MarginMode` only has to be one
byte read by a function of its own: the readers call `0x2925500` and
`0x3c418a0` for it, and this packet does not rebuild those.

## How the struct was found, and its name

- The byte catalogue lists 1,760 functions of #115 under half covered.
  These two were the largest pair that no README mentions.
- Both call a field visitor that the catalogue labels "l1/dex_registry
  RegisterPerpAsset2 fields (5f) JSON visit_str" (`0x2882e00`,
  `0x46924f0`), and name five fields in their "missing field" and
  "duplicate field" errors.
- **The name in #115 is `RegisterAssetRequest2`.** When the value comes as
  an array that is too short, each reader passes a pointer and length that
  #115 fills with the text `struct RegisterAssetRequest2 with 5 elements`
  (four operands a reader, through `0x6422038` in the first image). The
  text `RegisterPerpAsset2` of the catalogue label and of
  dex-registry-table-data-identity does not occur anywhere in the file.
- `verify.py` requires that text and the five field names, all read out of
  #115 through the relocated operands.

## What the bytes decide

Each row is one build of the first image with one thing changed, made
while working; `verify.py` reproduces only the last row. Only the last row
is equal to #115.

| Declaration | Bytes built | Against `0x1f3dfb0` |
|---|---:|---|
| `String`, `u8`, `String`, `u32`, `MarginMode` | 4,932 | other code |
| the same with `margin_table_id: NonZeroU32` | 4,818 | other code |
| the same with `margin_table_id: New<NonZeroU32>` | 4,825 | the same operations in the same order, but a frame of `0x128` where #115 has `0x118`, so 614 instructions differ in a stack offset or in `lea` against `mov` |
| the same and only `coin: New<String>` | 4,825 | as the row above |
| the same and `sz_decimals: New<u8>` | 4,737 | other code |
| the same and `margin_mode: New<MarginMode>` | 4,818 | other code |
| the result without `deny_unknown_fields` | 4,932 (measured from a clean directory; the same size as the first row by chance) | other code |
| the crate cut down to this one struct | 5,593 (second image 5,653) | other code: helpers that have no other user are inlined |
| **the declaration above** | **4,711** | **equal** |

So in #115 both text fields are newtypes around a `String`, the margin
table id is a newtype around a non-zero `u32`, no field has a default, and
unknown fields are refused.

## Prior work on main

| Packet | What it has | What this adds |
|---|---|---|
| [assets-json-struct-readers-wave2a](../RE-004-i3908-assets-json-struct-readers-wave2a/) | the method and the crate: `src/main.rs`, `src/capture.rs`, `src/stand_ins.rs` are its files unchanged, and `src/first.rs`, `src/second.rs` are its files with one module added. Its eight readers are still built here because they are the other users that keep the shared helpers out of line | one more struct, in both images |
| [dex-registry-table-data-identity](../RE-007-node115-dex-registry-table-data-identity/) | a declaration it calls `RegisterPerpAsset2`, with `String`, `u8`, `String`, `u32`, `String`, used for its field-name table; it registers no reader | the reader itself, the field types that give #115's bytes, and the name #115 has |
| [assets-rmp-serializers-wave3](../RE-004-i3908-assets-rmp-serializers-wave3/) | the layout of the five-field value written by `0x46af5c0` and `0x53a7140` | nothing about that writer |
| the byte catalogue | windows on the functions the two readers call; it labels `0x1d77470` and `0x3ef32a0` `deserialize_number`, where this build's symbol for the same call is `deserialize_u32` with the `NonZero<u32>` visitor | that each call of the build goes to one function of #115 (below) |

## Checks in `verify.py`

- Every byte outside a relocated field is equal, for the complete FDE.
- Each symbol the build refers to resolves to one address of #115 in every
  place it is used, and no address has two symbols (28 symbols a reader,
  22 of them functions; fields through a slot are followed through the
  filled slot).
- 14 callees, found by a part of the build's symbol name, are at the
  addresses that #115's own calls go to, as listed in `verify.py` (among
  them the field visitor, the string reader and `end_map`). The verifier
  does not read the catalogue.
- Six controls are refused: a changed byte, a missing relocation, a short
  extent, a call named as another function, the first body against the
  second function, and the field visitor expected at its MessagePack twin
  `0x2882d20`.

```sh
python3 research/work-items/RE-007-i3920-register-asset-request2-json-readers-115/verify.py \
  | diff -u research/work-items/RE-007-i3920-register-asset-request2-json-readers-115/offline.log -
python3 research/work-items/RE-007-i3920-register-asset-request2-json-readers-115/verify.py --rebuild
python3 tests/test_register_asset_request2_json_readers_115.py
```

`--rebuild` needs `cargo +1.95.0` and builds offline from the vendored
crates under `src/node-runtime/vendor` (release, opt-level 3, overflow
checks, thin LTO, 16 codegen units).

## Limits

- Equal bytes show the shape of the declaration, not its names: `New`,
  `MarginMode` and the module names are this packet's.
- The functions the readers call are not rebuilt here. A call is compared
  by where it goes, not by what is there.
- Neither reader is run, and who calls them is not established.
- The MessagePack reader of the same struct is not treated.
- No progress gate is requested.
