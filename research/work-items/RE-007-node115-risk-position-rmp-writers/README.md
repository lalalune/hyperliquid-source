# RE-007 #3920 · Position MessagePack writers at 0x5aee620 and 0x5aeeba0

- Target: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`,
  SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The binary was only read.
- Component: `risk` (the type `Position` is the value of `PositionMap`, which
  `RE-002-node115-trading-state-encoders/components.json` assigns to risk). Found while working through the
  dex-registry part list (issue 3920); the code is not registry code.
- Claim status: observation (byte comparison) for two complete `.text` FDEs. Field meanings come from the
  type library of RE-002-node115-trading-state-encoders and are inferences, not new evidence.

## Result

**2 windows, 3,440 B, relocation-qualified: 0 differences outside relocation fields, 3,123 B raw-equal.**

| Target FDE | Size | Writer | Caller |
|---|---:|---|---|
| `0x5aee620` | 1,406 | rmp-serde writer with out-of-line `write_str` 0x57cf860 | `collect_seq` 0x52e5070 (from PositionMap writer 0x517cb90) |
| `0x5aeeba0` | 2,034 | `Vec<u8>` writer, fixstr keys stored inline, 16 `reserve` calls | tuple writer 0x5313140 |

Both are `<Position as Serialize>::serialize` for `&mut rmp_serde::Serializer<W, C>` with Leverage and CumFunding
inlined. `records.json` lists every relocation field with the target address it decodes to: each probe callee
(`write_map_len`, `write_array_len`, `write_str`, `write_uint`, `write_sint`, `SerializeStructVariant::serialize_field`,
`RawVecInner::reserve`) lands on one #115 function, and the eleven one-byte key literals are compared byte for byte.

## Source

`probe/` is a copy of `RE-002-node115-trading-state-encoders/harness` (rustc 1.95.0, release, 16 codegen units,
ThinLTO, overflow checks) with three edits to `probe/l/src/exch.rs`, all read off the target body:

1. `Position.M` (MarginTableId) is skipped when it equals 20: the target counts `M != 20` into the map length
   (`cmp ebx, 0x14`) and jumps over the key and value.
2. The three `CumFunding` fields `a`, `o`, `c` are skipped when zero: the target counts the non-zero fields
   before it writes the inner map and tests each one before writing it.
3. The exerciser calls `all::<CumFunding>()` and `all::<Leverage>()` are left out. With them, those encoders
   have a second caller and stay out of line in the 0x5aee620 writer; in #115 they are inlined.

`sweep.py` undoes each edit in turn and rebuilds (logged in `offline.log`): edits 1 and 2 are needed for both
windows, edit 3 for 0x5aee620 only.

## Reproduce

```
python3 verify.py            committed bodies, relocations, literals, single-byte rejection
python3 verify.py --rebuild  compile probe/ and require the same bodies (about 4 minutes)
python3 sweep.py             the three source controls (about 10 minutes)
```

## Limitations

- Only these two instances are claimed. The JSON writers of `Position` in the probe (765, 1,136, 1,367 B) match
  no #115 FDE and are not registered.
- Call targets are relocation fields: they are decoded and listed, not part of the byte equality.
- Edits 1 and 2 change the RE-002 type library only in this copy; the RE-002 harness and bodies are untouched.
