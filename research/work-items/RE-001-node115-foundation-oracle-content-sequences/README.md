# RE-001 #3906 · Oracle Content sequences and local value readers

Foundation, vendored Serde. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 9cd2205810. Do the two sequence readers with different
destinations from the [earlier sequences](../RE-001-foundation-oracle-seq)
use the same decoders as the [map entries](../RE-001-node115-foundation-oracle-content-entries)?

## Observations

| Caller → site | Sequence FDE, exclusive end | Raw | Outside fields |
| --- | --- | --- | --- |
| 0x37818f0 → 0x37819ab | 0x3b7be70..0x3b7c197 | 733/807 | 727/727 |
| 0x376e230 → 0x376e2eb | 0x3b7fc90..0x3b8008f | 946/1023 | 943/943 |

| Sequence site | Map site | Destination | Matched helper size |
| --- | --- | --- | --- |
| 0x3b7bfab | 0x3b7522c | 0x3976ba0 | 805 |
| 0x3b7c017 | 0x3b75264 | 0x39a50a0 | 3,743 |
| 0x3b7fdf7 | 0x3b74aec | 0x3977330 | 1,072 |
| 0x3b7fe77 | 0x3b74b05 | 0x39afe30 | 4,924 |

Both sequence parents and map parents 0x3753c40 and 0x3737b00
compare the count against 18,724, scale by 56 and call 0x3cbcfb0.
For each row of the second table both object relocations name the
same definition in the same compilation unit. Their corresponding
direct calls in the target resolve to the same address. Both vtables
at 0x646f658 and 0x6473b80 have null drop slots, with size/alignment
0/1 and 8/8. The methods at +24 point to 0x38db600 and 0x5c4ef80.
Both formatter bodies match outside their own fields. The overflow
Location at 0x6473fb8 agrees on src/private/de.rs, line 1575, column 21.

## Interpretation and controls

The [second MIT model](../RE-001-foundation-oracle-seq/src/lib.rs)
retains Units and DecimalString stand-ins. It explains the JSON and
MessagePack sequence readers, the two map entries and both pairs
of key and value helpers in one build. The earlier map model missed
the two value decoders at 3,842 vs 3,743 and 5,044 vs 4,924 bytes.
The models differ in several choices. The exact domain types and
the individual cause of the change remain open.

The [checker](compare.py) compares two fresh six-unit builds. All six
map objects and Serde unit zero agree. Both earlier sequence bodies
also pass the masked comparison at 0x21e70d0 and 0x21ea740, but each
has 13 different destinations. This adds two FDEs with zero additional
compiled body hashes. Only these two are registered. They give 1,679
of 1,830 raw bytes and 1,670 of 1,670 outside 40 four-byte PC32,
GOTPCREL and PLT32 fields, all with addend -4. Neither is raw-identical.

[Raw results](offline.log) and [records](census.json) include the
ordered targets, checked helpers, hashes and LSDA bytes. The replay
checks CFI outside address references, rejects an opcode flip and a
one-byte shift, and detects each displaced binding even when masking
accepts the change. The direct internal helper comparisons also pass
outside fields. Remaining gaps include recursive bindings, complete
data and vtable identity, build prefixes, parents and linked layout.
No gate change.

## Reproduction

Linux x86-64, rustc 1.95.0, LLVM 22.1.2, Python 3.12 with assertions,
pyelftools, Capstone 5 and GNU c++filt. Use fresh directories from
the repository root. The two map builds share the locked offline
dependency build. No captured or probe binary runs.

```sh
p=research/work-items/RE-001-node115-foundation-oracle-content-sequences
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
python3 -B research/work-items/RE-001-foundation-map-json/stage.py work/srows29
CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=4 RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0' cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu --manifest-path work/srows29/Cargo.toml --target-dir work/rows29a
d=research/work-items/RE-001-foundation-oracle-seq
for i in a b; do bash "$d/build.sh" work/qctrl29$i work/rows29a 6; done
python3 -B "$d/control.py" work/qctrl29{a,b} >work/qctrl29.log
python3 -B "$p/compare.py" work/qctrl29{a,b} >work/repeatqctrl29.log
cmp "$p/offline.log" work/repeatqctrl29.log
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
python3 tools/byte_window_overlaps.py
```

Initial capture used compare.py --write. Register through census.py
--register and regenerate with make catalogue.
