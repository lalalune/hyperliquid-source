# RE-001 #11390 p03 · AccessListItem JSON serializer at 0x5adf360

Linux x86-64 hl-node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. MIT. No gate change. Published-crate code
(`dependency: vendored-crates`, `vendored-crates:alloy-eip2930`), not first-party credit.

## Result

0x5adf360..0x5adf473 (275 bytes, a complete .eh_frame FDE) equals one rebuilt post-ThinLTO function outside its
relocation fields: 248 raw-equal bytes, 247 one-bit changes outside the fields rejected, every masked field resolves to
an equal function or data object (`packet.py --verify`, [offline.log](offline.log)). The blanked-address objdump
listing of all 72 instructions is equal.

Function: alloy-eip2930 0.2.4 derived `Serialize for AccessListItem`, serializer `&mut serde_json::Serializer<&mut
Vec<u8>>` with CompactFormatter (keys `address` and `storageKeys`; callees are the two `SerializeMap::serialize_entry`
instances at 0x5091f70 and 0x5074410).

## Build

The harness is the existing packet [RE-002-node115-deps-wave-alloy-serde](../RE-002-node115-deps-wave-alloy-serde),
built unchanged with `--features encode` and 8 codegen units (rustc 1.95.0, ThinLTO, `-C save-temps`):
`bash research/work-items/RE-001-i11390-p03-eip2930-accesslist-json/rebuild.sh <new dir>` from the repository root.

## Method and limits

- The relocation field values are decoded from #115 and their destinations checked against what the object names
  (packet.py docstring); this is not a linked reproduction.
- Earlier builds of the same harness (json-str at 16 units, all features at 64) give a 281-byte body that differs at
  two places (`inc rax; mov [r14+0x10],rax` where #115 has `inc qword ptr [r14+0x10]`). The sweep at the end of
  offline.log (all 4/8/16/32, encode 4/8, json-str 4/8) was run on a copy of the harness with absolute patch paths and
  without `--remap-path-prefix`; only encode at 8 units gives 0x113 bytes. So the #115 body depends on the codegen-unit
  partition; this partition reproduces it, which is not proof of #115's own unit count.
- 0x5adf0b0 and 0x5adf480 (other AccessListItem serializer instances) were already registered by the alloy-serde packet.

## Check

```
python3 -B research/work-items/RE-001-i11390-p03-eip2930-accesslist-json/packet.py \
    --packet research/work-items/RE-001-i11390-p03-eip2930-accesslist-json --verify
(cd research/work-items/RE-001-i11390-p03-eip2930-accesslist-json && sha256sum -c MANIFEST.sha256)
```
