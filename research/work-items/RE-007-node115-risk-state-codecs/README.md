# RE-007 node #115: serde code of quantities, margin tiers and exchange records

Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Component risk (issue 3916).
Crate: `src/node115-risk-state-codecs`, rustc 1.95.0, ThinLTO, 16 codegen units, dependencies from the repository vendored sources.

## Result

44 complete FDEs, 19004 bytes: every byte outside relocation fields is equal (17336 raw-equal bytes, 1804 bytes in relocation fields).
The relocation fields are masked, not linked: the compiled object leaves them unresolved. This is a partial packet and changes no gate.

| Owner | Windows | Bytes | Raw-equal |
|---|---:|---:|---:|
| assets | 21 | 2961 | 2389 |
| risk | 11 | 6257 | 5696 |
| rust-core | 2 | 1036 | 964 |
| vendored-crates | 10 | 8750 | 8287 |

**Checked for each window.** The FDE extent, every byte outside relocation fields, and the data behind every data relocation: strings, string slices and format templates are byte-equal, and panic locations name the same file, line and column. `offline.log` lists each field with its content.

**Not checked.** Fields that refer to functions are recorded with the address the target selects there. Their identity is not proved here. Copies of one shape share one compiled body; each copy was compared with it separately.

**Observed.** Each quantity visitor writes "<int><suffix> for <Name>Priv" through `format!`, with an empty suffix passed as an argument. The integer is `i64` for `NtliPriv` and `SziPriv`, `NonZeroU64` for `PxPriv` and `u64` for the others. `RawMarginTier` has the fields `lowerBound` and `maxLeverage`, `RawMarginTable` has `description` and `marginTiers`. Both are serialized into serde `Content`, with the serde_json and the rmp-serde error type.

`OraclePx` has the fields `u`, `p`, `d`; `u` is left out when it equals 1970-01-01 (packed date 0xf6401a). `OracleKindMap` is a newtype over an array of three. One record holds a single field `pxs2`, a list of `OracleKindMap<OraclePx>`.

**Inferred.** The name `OraclePxs` is ours: the body loads only the field name. The enum that contains the margin table is our own model: serde uses `Content` for the fields of a tuple or struct variant inside an internally tagged enum, but the real enum is not recovered here.

## Reproduce

    python3 research/work-items/RE-007-node115-risk-state-codecs/verify.py            # committed bodies against the target
    python3 research/work-items/RE-007-node115-risk-state-codecs/verify.py --rebuild  # compile again, require identical bodies
    python3 -m unittest tests.test_risk_state_codecs_115

## Windows

| Extent | Bytes | Owner | Function |
|---|---:|---|---|
| `0x221d1f0..0x221d58a` | 922 | vendored-crates | <&mut rmp_serde::encode::Serializer<&mut rmp_serde::encode::FallibleWriter> as serde_core::ser::Serializer>::collect_seq::<&alloc::vec::Vec<oracle::OracleKindMap<oracle::OraclePx>>> |
| `0x226ad90..0x226b56b` | 2011 | vendored-crates | <&mut rmp_serde::encode::Serializer<&mut rmp_serde::encode::FallibleWriter> as serde_core::ser::Serializer>::serialize_newtype_struct::<[alloc::vec::Vec<(oracle::Perp, qty::Px)>; 3: usize]> |
| `0x226e4c0..0x226e64c` | 396 | vendored-crates | <&mut rmp_serde::encode::Serializer<&mut rmp_serde::encode::FallibleWriter> as serde_core::ser::Serializer>::serialize_newtype_struct::<[oracle::OraclePx; 3: usize]> |
| `0x22725e0..0x2272766` | 390 | vendored-crates | <&mut rmp_serde::encode::Serializer<alloc::vec::Vec<u8>> as serde_core::ser::Serializer>::serialize_newtype_struct::<[oracle::OraclePx; 3: usize]> |
| `0x22931a0..0x22933a6` | 518 | rust-core | core::iter::traits::iterator::Iterator::try_for_each::call::<&(oracle::Perp, qty::Px), core::result::Result<(), rmp_serde::encode::Error>, <&mut rmp_serde::encode::Serializer<&mut rmp_serde::encode::FallibleWriter> as serde_core:: |
| `0x2420340..0x24203cd` | 141 | assets | serde Visitor::expecting of the private quantity NtliPriv: writes format!("i64<suffix> for NtliPriv") with an empty suffix |
| `0x2420690..0x242071d` | 141 | assets | serde Visitor::expecting of the private quantity PxPriv: writes format!("NonZeroU64<suffix> for PxPriv") with an empty suffix |
| `0x25eb5f0..0x25eb67d` | 141 | assets | serde Visitor::expecting of the private quantity BigNtlPriv: writes format!("u64<suffix> for BigNtlPriv") with an empty suffix |
| `0x25eba20..0x25ebaad` | 141 | assets | serde Visitor::expecting of the private quantity WeiPriv: writes format!("u64<suffix> for WeiPriv") with an empty suffix |
| `0x25ebbb0..0x25ebc3d` | 141 | assets | serde Visitor::expecting of the private quantity SziPriv: writes format!("i64<suffix> for SziPriv") with an empty suffix |
| `0x28983a0..0x2898522` | 386 | risk | RawMarginTable::serialize into serde Content, as a field of a tagged enum variant, with the serde_json error type |
| `0x2898900..0x2898aa3` | 419 | risk | RawMarginTable::serialize into serde Content, as a field of a tagged enum variant, with the rmp-serde error type |
| `0x2c7cd80..0x2c7ce0d` | 141 | assets | serde Visitor::expecting of the private quantity SzPriv: writes format!("u64<suffix> for SzPriv") with an empty suffix |
| `0x2d18300..0x2d18506` | 518 | risk | <oracle::OraclePxs as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter>> |
| `0x2d4a440..0x2d4a4cd` | 141 | assets | serde Visitor::expecting of the private quantity NtlPriv: writes format!("u64<suffix> for NtlPriv") with an empty suffix |
| `0x38b8990..0x38b8b96` | 518 | risk | <oracle::OraclePxs as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter>> |
| `0x3c4cea0..0x3c4cf2d` | 141 | assets | serde Visitor::expecting of the private quantity PxPriv: writes format!("NonZeroU64<suffix> for PxPriv") with an empty suffix |
| `0x3d4df00..0x3d4e33e` | 1086 | risk | <oracle::OracleKindMap<alloc::vec::Vec<(oracle::Perp, qty::Px)>> as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter>> |
| `0x4162220..0x41625ba` | 922 | vendored-crates | <&mut rmp_serde::encode::Serializer<&mut rmp_serde::encode::FallibleWriter> as serde_core::ser::Serializer>::collect_seq::<&alloc::vec::Vec<oracle::OracleKindMap<oracle::OraclePx>>> |
| `0x419b780..0x419bf5b` | 2011 | vendored-crates | <&mut rmp_serde::encode::Serializer<&mut rmp_serde::encode::FallibleWriter> as serde_core::ser::Serializer>::serialize_newtype_struct::<[alloc::vec::Vec<(oracle::Perp, qty::Px)>; 3: usize]> |
| `0x419cb90..0x419cd16` | 390 | vendored-crates | <&mut rmp_serde::encode::Serializer<alloc::vec::Vec<u8>> as serde_core::ser::Serializer>::serialize_newtype_struct::<[oracle::OraclePx; 3: usize]> |
| `0x419ed60..0x419eeec` | 396 | vendored-crates | <&mut rmp_serde::encode::Serializer<&mut rmp_serde::encode::FallibleWriter> as serde_core::ser::Serializer>::serialize_newtype_struct::<[oracle::OraclePx; 3: usize]> |
| `0x41c7cc0..0x41c7ec6` | 518 | rust-core | core::iter::traits::iterator::Iterator::try_for_each::call::<&(oracle::Perp, qty::Px), core::result::Result<(), rmp_serde::encode::Error>, <&mut rmp_serde::encode::Serializer<&mut rmp_serde::encode::FallibleWriter> as serde_core:: |
| `0x4228e40..0x4228ecd` | 141 | assets | serde Visitor::expecting of the private quantity WeiPriv: writes format!("u64<suffix> for WeiPriv") with an empty suffix |
| `0x4228fd0..0x422905d` | 141 | assets | serde Visitor::expecting of the private quantity BigNtlPriv: writes format!("u64<suffix> for BigNtlPriv") with an empty suffix |
| `0x4229280..0x422930d` | 141 | assets | serde Visitor::expecting of the private quantity NtliPriv: writes format!("i64<suffix> for NtliPriv") with an empty suffix |
| `0x4229370..0x42293fd` | 141 | assets | serde Visitor::expecting of the private quantity SzPriv: writes format!("u64<suffix> for SzPriv") with an empty suffix |
| `0x4229540..0x42295cd` | 141 | assets | serde Visitor::expecting of the private quantity NtlPriv: writes format!("u64<suffix> for NtlPriv") with an empty suffix |
| `0x4229970..0x42299fd` | 141 | assets | serde Visitor::expecting of the private quantity SziPriv: writes format!("i64<suffix> for SziPriv") with an empty suffix |
| `0x469c500..0x469c6f6` | 502 | risk | <margin::RawMarginTier as serde_core::ser::Serialize>::serialize::<&mut rmp_serde::encode::Serializer<alloc::vec::Vec<u8>>> |
| `0x4d9c0a0..0x4d9c12d` | 141 | assets | serde Visitor::expecting of the private quantity NtlPriv: writes format!("u64<suffix> for NtlPriv") with an empty suffix |
| `0x4d9c730..0x4d9c7bd` | 141 | assets | serde Visitor::expecting of the private quantity WeiPriv: writes format!("u64<suffix> for WeiPriv") with an empty suffix |
| `0x50d8f90..0x50d901d` | 141 | assets | serde Visitor::expecting of the private quantity BigNtlPriv: writes format!("u64<suffix> for BigNtlPriv") with an empty suffix |
| `0x50d9120..0x50d91ad` | 141 | assets | serde Visitor::expecting of the private quantity PxPriv: writes format!("NonZeroU64<suffix> for PxPriv") with an empty suffix |
| `0x50d9290..0x50d931d` | 141 | assets | serde Visitor::expecting of the private quantity SzPriv: writes format!("u64<suffix> for SzPriv") with an empty suffix |
| `0x5180000..0x5180206` | 518 | risk | <oracle::OraclePxs as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter>> |
| `0x51ad530..0x51ad5bd` | 141 | assets | serde Visitor::expecting of the private quantity SziPriv: writes format!("i64<suffix> for SziPriv") with an empty suffix |
| `0x51ada40..0x51adacd` | 141 | assets | serde Visitor::expecting of the private quantity NtliPriv: writes format!("i64<suffix> for NtliPriv") with an empty suffix |
| `0x52998b0..0x5299c4a` | 922 | vendored-crates | <&mut rmp_serde::encode::Serializer<&mut rmp_serde::encode::FallibleWriter> as serde_core::ser::Serializer>::collect_seq::<&alloc::vec::Vec<oracle::OracleKindMap<oracle::OraclePx>>> |
| `0x52f9ed0..0x52fa056` | 390 | vendored-crates | <&mut rmp_serde::encode::Serializer<alloc::vec::Vec<u8>> as serde_core::ser::Serializer>::serialize_newtype_struct::<[oracle::OraclePx; 3: usize]> |
| `0x535f760..0x535f903` | 419 | risk | RawMarginTier::serialize into serde Content, as a field of a tagged enum variant, with the rmp-serde error type |
| `0x53601d0..0x5360373` | 419 | risk | RawMarginTable::serialize into serde Content, as a field of a tagged enum variant, with the rmp-serde error type |
| `0x53604c0..0x5360642` | 386 | risk | RawMarginTable::serialize into serde Content, as a field of a tagged enum variant, with the serde_json error type |
| `0x5361320..0x536175e` | 1086 | risk | <oracle::OracleKindMap<alloc::vec::Vec<(oracle::Perp, qty::Px)>> as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter>> |
