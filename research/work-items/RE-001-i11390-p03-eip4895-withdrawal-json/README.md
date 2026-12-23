# RE-001 #11390 p03 · Withdrawal JSON serializer at 0x5abb420

Linux x86-64 hl-node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. MIT. No gate change. Published-crate code
(`dependency: vendored-crates`, `vendored-crates:alloy-eips`), not first-party credit.

## Result

0x5abb420..0x5abb54f (303 bytes, a complete .eh_frame FDE) equals one rebuilt post-ThinLTO function outside its
relocation fields: 261 raw-equal bytes, 259 one-bit changes outside the fields rejected (`packet.py --verify`,
[offline.log](offline.log)).

Function: alloy-eips 2.1.1 derived `Serialize for eip4895::Withdrawal` into `&mut serde_json::Serializer<&mut Vec<u8>>`
(CompactFormatter). The key strings read from #115 are `index` 0x93e2a0, `validatorIndex` 0x93e2a5, `address` 0x93e2b3,
`amount` 0x93e2ba.

References (offline.log, `--write` verdicts): four data objects equal, three calls equal (address `serialize_entry`
0x5091f70, `Compound as SerializeMap` end 0x5b67e00, `RawVecInner::reserve` 0x5963a10), one GOT call equal
(`serde_json::Error::syntax` 0x5c54800). The three calls to the u64-quantity `SerializeMap::serialize_entry` at
0x506b3e0 reach a callee that this build compiles to 395 bytes where #115 has 384; that callee is registered by another
packet (`research/byte-windows/dep-p19-json-uint-entry.json`), not by this one.

## Build

Harness: the existing packet [RE-002-node115-deps-wave-alloy-serde](../RE-002-node115-deps-wave-alloy-serde), built
unchanged with `--features encode,wrapped` and 32 codegen units (rustc 1.95.0, ThinLTO, `-C save-temps`):
`bash research/work-items/RE-001-i11390-p03-eip4895-withdrawal-json/rebuild.sh <new dir>` from the repository root.

## Method and limits

- The relocation field values are decoded from #115 and their destinations checked against what the object names
  (packet.py docstring). This is not a linked reproduction.
- The body size depends on the feature set and codegen-unit count (sweep at the end of offline.log: 20 builds, only
  encode,wrapped at 32 units gives 303 bytes). This layout reproduces the #115 body; it does not prove #115's own unit count.

## Check

```
python3 -B research/work-items/RE-001-i11390-p03-eip4895-withdrawal-json/packet.py \
    --packet research/work-items/RE-001-i11390-p03-eip4895-withdrawal-json --verify
(cd research/work-items/RE-001-i11390-p03-eip4895-withdrawal-json && sha256sum -c MANIFEST.sha256)
```
