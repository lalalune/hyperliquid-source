# RE-001 #3906 · Oracle change entries in two Content map visitors

Foundation, vendored Serde. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 69bba5c980. The [scalar probe](../RE-001-foundation-oracle-scalar)
left two entry readers outside its results because the key, value,
cleanup and panic Location references differed. Do these destinations
support the same types at the two foundation callers?

## Observations

| Caller → call site | Entry FDE (ELF VA, exclusive end) | Raw | Outside fields |
| --- | --- | --- | --- |
| 0x3737b00 → 0x3737bbb | 0x3b74a40..0x3b74c12 | 422/466 | 422/422 |
| 0x3753c40 → 0x3753cfb | 0x3b75180..0x3b7533e | 403/446 | 402/402 |

Both callers clamp preallocation at 18,724 rows (1 MiB divided by 56,
rounded down). The first entry calls 0x3977330 for the key and
0x39afe30 for the value. The second calls 0x3976ba0 and 0x39a50a0.
Both value readers load 0x6473298, pointing at the five-element
UnvalidatedReferenceOracleConfigChange descriptor at 0x7af8ce.
Their field table at 0x6492c28 contains m, n, r, k, c in that order.
Four cleanup calls per entry reach 0x3b62630. The pair-count overflow
Location at 0x6473b50 has the same target path and coordinates as
0x642c0d0. The compiled path suffix is src/private/de.rs and line
1641, column 21 agree. The build path prefix is outside the claim.

## Interpretation and comparison

The MIT Rust [probe](../RE-001-foundation-oracle-scalar/src/lib.rs)
uses ReferenceOracleScalar keys and UnvalidatedReferenceOracleConfigChange
values. Its owned Content MapDeserializer instantiations explain the
MessagePack and JSON error layouts respectively. The compiled key
decoders (1,072 and 805 bytes) and Content drop (445 bytes) also
match outside fields. They are already registered. The value decoders
miss in this build at 5,044 vs 4,924 and 3,842 vs 3,743 bytes.
This limits attribution to the observed type evidence and layout.

Two eight-unit ThinLTO builds agree on all eight map objects and
state unit 12. Six units reproduce both entries too, but the equal-length
callers then have 63 and 59 differences outside fields. The result
covers two entry FDEs, 825/912 raw and 824/824 outside 22 four-byte
PLT32, GOTPCREL and PC32 fields with addend -4. Zero raw-identical.
These are two additional target extents with **no new compiled body
hashes** relative to 0x21e6a90 and 0x21e6e40. Each changes seven
referents. The checker tests each target independently and rejects
a key call redirected to the earlier instance. No credit for any caller,
earlier entry, or helper.

[Raw output](offline.log) and [records](census.json) retain displacements,
symbols, hashes, CFI checks outside CIE distance, personality, PC and
LSDA references, and two 48-byte exception tables. A one-byte shift
and an opcode flip fail the masked comparison. Flipping each displacement
passes masking and fails destination validation. Full recursive helper
identity, remaining data, vtables and linked placement remain open.
No gate change. Next resolve the different value decoder lengths.

## Reproduction

Linux x86-64, rustc 1.95.0, LLVM 22.1.2, Python 3.12 with assertions,
pyelftools, Capstone 5 and GNU c++filt. Use fresh directories from
the repository root. The two map builds share the locked offline
dependency build. No captured or probe binary runs.

```sh
p=research/work-items/RE-001-node115-foundation-oracle-content-entries
d=research/work-items/RE-001-foundation-oracle-scalar
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
python3 -B research/work-items/RE-001-foundation-map-json/stage.py work/srows29
CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=4 RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0' cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu --manifest-path work/srows29/Cargo.toml --target-dir work/rows29a
for i in a b; do bash "$d/build.sh" work/scalar29$i work/rows29a 8; done
bash "$d/build.sh" work/scalar29c work/rows29a 6
python3 -B "$p/compare.py" work/scalar29{a,b,c} >work/scalar-repeat29.log
cmp "$p/offline.log" work/scalar-repeat29.log
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
python3 tools/byte_window_overlaps.py
```

Initial capture used compare.py --write. Register through census.py
--register and regenerate with make catalogue.
