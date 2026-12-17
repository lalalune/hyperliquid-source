**Checked for each window.** The FDE extent, every byte outside relocation fields, and the data behind every data relocation: strings, string slices and format templates are byte-equal, and panic locations name the same file, line and column. `offline.log` lists each field with its content.

**Not checked.** Fields that refer to functions are recorded with the address the target selects there. Their identity is not proved here. Copies of one shape share one compiled body; each copy was compared with it separately.

**Observed.** Each quantity visitor writes "<int><suffix> for <Name>Priv" through `format!`, with an empty suffix passed as an argument. The integer is `i64` for `NtliPriv` and `SziPriv`, `NonZeroU64` for `PxPriv` and `u64` for the others. `RawMarginTier` has the fields `lowerBound` and `maxLeverage`, `RawMarginTable` has `description` and `marginTiers`. Both are serialized into serde `Content`, with the serde_json and the rmp-serde error type.

`OraclePx` has the fields `u`, `p`, `d`; `u` is left out when it equals 1970-01-01 (packed date 0xf6401a). `OracleKindMap` is a newtype over an array of three. One record holds a single field `pxs2`, a list of `OracleKindMap<OraclePx>`.

**Inferred.** The name `OraclePxs` is ours: the body loads only the field name. The enum that contains the margin table is our own model: serde uses `Content` for the fields of a tuple or struct variant inside an internally tagged enum, but the real enum is not recovered here.
