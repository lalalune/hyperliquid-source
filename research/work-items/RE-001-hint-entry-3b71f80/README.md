# RE-001 #3906 · Which enum follows the nested text key at 0x3b71f80?

Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation allocation, vendored-crates. Source baseline aa193c41c4.
The existing [text entry models](../RE-001-node115-foundation-content-text-entries/)
matched three sibling map entries. This fourth call from the
[wave 5 map visitor](../RE-001-node115-foundation-smallmap-content-wave5/records.json)
admits multiple enum models even after comparing the generic decoder.

## Evidence

All coordinates are ELF VAs. The FDE starting at 0x37275c0 calls
0x3b71f80 at 0x372767d. The complete 542-byte reader ends at 0x3b7219e
exclusive, FDE 0x123d318, LSDA 0x2f3030. After testing the end pointer
or tag 22 it consumes a pair of 32-byte Content values. The increment
checks overflow against private/de.rs line 1641 column 21. Tag 19
selects boxed or direct key input. Calls at 0x3b72060 and 0x3b72081
reach 0x3b52830. After the key result tag check the value call at
0x3b720a4 reaches 0x3977b10. Success stores three words and one enum
byte at output offsets 8, 16, 24 and 32.

The 1,072-byte enum decoder calls 0x445faa0. Its first operand binds
variant_seed at 0x394be00, with field visitors at 0x44623c0 and 0x4461d50.
The four jump tables at 0x7cebf4, 0x7a2ba4, 0x7cef24 and 0x7cef84
agree in all 53 entries after placement. The target field visitor
uses 0x648b458 on unknown names.
All seven pointer/length strings agree with the compiled visitor
in order, including uInt and uDecimal. The overlapping loads at
0x446245d..0x446247b compare shortString. This supports the HintKind
model from [outcome.rs](../../../src/node115-alt-trading-action-deserialize/src/outcome.rs)
with a nested owned string key. It leaves the original concrete map
type and source-level key names unknown.

## Implementation and comparison

[build.sh](build.sh) reuses the MIT text entry and oracle scalar builds
with three sets of map instantiations. It stages the repository's
HintKind definition unchanged in an external module compiled as an rlib.
The only registered body comes from the build retaining both enums.
It matches 474/542 raw bytes and 474/474 outside 17 four-byte PC32,
GOTPCREL or PLT32 fields with addend -4. All root operands resolve
to their checked destinations. The two runs agree on the root,
CFI outside placed references, 64 LSDA bytes, helpers and controls.
The comparator checks GOT addends, the resume import, location suffix,
caller and actual call sites. Shifts, short and long inputs and one
bit flipped at every root byte fail.

| Specialization context | Equal outside fields | Extent misses, compiled vs target |
|---|---|---|
| Both enums | HintKind root, enum decoder, Content drop | key visitor 771/821, visit_enum 754/1066 |
| Original scalar | scalar root, key visitor | enum 2489/1072 |
| HintKind substituted at the text key | both enum decoders, HintKind visit_enum, variant_seed and both field visitors | HintKind root 453/542, scalar visit_enum 341/1066 |

The scalar and HintKind roots emit identical unlinked bytes. The
substitution build emits identical 1,072-byte generic decoders too.
Their outgoing visitor symbols differ. Only HintKind matches through
the seven field names. The separate builds explain the type evidence
without claiming one linked reproduction. Helpers, controls and the
alternative root add no credit. Deeper drop and error paths, vtables,
other jump tables, helper unwind data and final placement remain open.
No gate change. Next test whether cross-unit import choices can
recover the full HintKind chain in a single build.

## Reproduce

Run from the repository root on Linux x86-64 in fresh ignored
directories. No probe or captured program executes. Rust 1.95.0,
checked overflow, four units and ThinLTO. The two fresh map builds
share the staged locked dependencies. [offline.log](offline.log)
contains versions and results, [census.json](census.json) includes
raw bodies, failed models, symbols, edges and masks. [bodies.bin](bodies.bin)
contains the unlinked root STT_FUNC.

```sh
p=research/work-items/RE-001-hint-entry-3b71f80
mkdir -p work/i82
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-001-foundation-map-json/stage.py work/srows82
CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=4 RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0' cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu --manifest-path work/srows82/Cargo.toml --target-dir work/i82/deps
for i in a b; do bash "$p/build.sh" work/i82/hint$i work/i82/deps; done
python3 -B "$p/census.py" work/i82/hinta work/i82/hintb
python3 -m pytest -q tests/test_register_census_delta.py
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

To regenerate append --write to the census command. Initial registration
uses python3 -B "$p/register.py" followed by make catalogue.
