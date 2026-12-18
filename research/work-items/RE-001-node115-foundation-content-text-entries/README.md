# RE-001 #3906 · Nested string key visitors and three Content map entries

Foundation, vendored Serde. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 6fbce5931b. Do the two key calls in each reader represent
the same newtype visitor, and do the two JSON readers share one?

## Observations

| Caller → site | Entry FDE, exclusive end | Key helper | Value helper | Raw | Outside fields |
| --- | --- | --- | --- | --- | --- |
| 0x37430c0 → 0x37431a5 | 0x3b721a0..0x3b723ce | 0x3b52830 | 0x3a9bfb0 | 490/558 | 490/490 |
| 0x373ae60 → 0x373af30 | 0x3b72e80..0x3b7308c | 0x3b52b70 | 0x3975910 | 456/524 | 456/456 |
| 0x3753ea0 → 0x3753f95 | 0x3b74320..0x3b74535 | 0x3b52b70 | 0x3a9f2e0 | 465/533 | 465/465 |

| Key FDE, exclusive end | Incoming call offsets from entry | String destination | Raw | Outside fields |
| --- | --- | --- | --- | --- |
| 0x3b52830..0x3b52b65 | +0xdb and +0xfc | 0x398c430 | 789/821 | 789/789 |
| 0x3b52b70..0x3b52cee | +0xdc and +0xfd in both JSON readers | 0x398c560 | 346/382 | 346/346 |

The outer Content tag check selects a boxed payload or the current
Content. Both paths call the same key helper. Each helper has two
further checks for 0x13 and three string call sites. The two JSON
entries share the same first six destinations except the value call.
Their parent counts are capped at 32,768 and 21,845 respectively.
The MessagePack caller has the latter cap too.

## Model and limitations

The [independent Rust probe](src/lib.rs) retains SmallMap specializations
with three newtype layers around a string for the key. The compiled
visit_newtype_struct bodies match both key helpers. The value models
are two newtype layers around String or the repository ReferenceOracleScalar
enum. A 1 MiB cap predicts the observed bounds for 48-byte text pairs
and 32-byte string and enum pairs. The source types model these layouts.
Exact domain identity and recursive equivalence remain open.

Two fresh four-unit builds agree on all map objects. The [output](offline.log)
and [census](census.json) cover five distinct FDEs, counting the shared
visitor once. Of 2,818 bytes, 2,546 agree raw and all 2,546 outside
68 four-byte PLT32, GOTPCREL and PC32 fields agree. No raw-identical FDE.
The checker verifies the ordered destinations, GOT slots, unwind import,
overflow Location suffix and coordinates, Content drop body outside fields,
CFI outside address references and exception tables. A one-byte shift
and bit flip fail comparison. Flipping each displacement passes the
mask and fails destination validation.

Four-unit string helpers measure 295/296 and 464/401 compiled/target
bytes. The three value calls have stand-ins of 671/666, 1,905/805
and 409/400 bytes in table order. The two-unit control reproduces
the 296 and 401-byte StringVisitor paths and the 805-byte enum decoder
outside fields, but the entries shrink to 469, 435 and 444 bytes.
The two text value bodies remain unresolved in this probe. No credit
for helpers outside the tables. Other data, vtables, deeper callees,
path prefixes and linked placement remain open. No gate change.

## Reproduction

Linux x86-64, rustc 1.95.0, LLVM 22.1.2, Python 3.12 with assertions,
pyelftools, Capstone 5 and GNU c++filt. Use fresh directories from
the repository root. The three map builds share the locked offline
dependency build. No captured or probe binary runs.

```sh
p=research/work-items/RE-001-node115-foundation-content-text-entries
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
python3 -B research/work-items/RE-001-foundation-map-json/stage.py work/srows29
CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=4 RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0' cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu --manifest-path work/srows29/Cargo.toml --target-dir work/rows29a
for i in a b; do bash "$p/build.sh" work/yentries29$i work/rows29a; done
bash "$p/build.sh" work/yentries29c work/rows29a 2
python3 -B "$p/compare.py" work/yentries29{a,b,c} >work/repeatyentries29.log
cmp "$p/offline.log" work/repeatyentries29.log
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
python3 tools/byte_window_overlaps.py
```

Initial capture used compare.py --write. Register through census.py
--register and regenerate with make catalogue.
