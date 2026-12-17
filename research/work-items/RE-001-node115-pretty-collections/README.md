# RE-001 #3929 · Pretty JSON for integer pairs and token_infos

Linux x86-64 hl-node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 1885f30f46. Two complete empty-attribution s3 ledger FDEs.
Both are vendored-crates. The map uses the foundation allocation of the pair
writer family in RE-002-node115-json-l1map-pair-seq. The vector uses assets. No gate change.

## Evidence

All coordinates are ELF VAs with exclusive ends. The caller at
0x465ba50..0x465bba8 is the registered pretty serialize_entry
node115-jsonentry-variant-465ba50. It scales the ring offset by 16
at 0x465bb02 and calls 0x4616250 at 0x465bb56. frames.txt preserves
the call bytes and both unwind programs.

At 0x4616250..0x46169b0 the writer copies 72 iterator bytes. It tests
tag 2 at 0x461628d, advances the ring by 16 with the value at +8
(0x4616375, 0x4616381), or calls 0x37c3750 at 0x4616395. It writes
the inner opening bracket at 0x46164b7 and newline at 0x46164cf,
passes the key qword to 0x37be790 at 0x461654b, stores comma and
newline at 0x4616570, and passes the value qword to the unsigned itoa
writer 0x3d169d0 at 0x46165fd. The two overflow paths reference
serde_json/src/ser.rs at 1979:9 and 1989:9 (0x6493860 and 0x6493890).

### Spot metadata vector

The enclosing record at 0x3c43ae0..0x3c43de3 loads token_infos from
0x7b989f at 0x3c43b5b. It passes the vector at +24 to 0x45fbd30 at
0x3c43bae. The writer reads its pointer and length at +8 and +16,
computes the end with a 344-byte stride (0x45fbd8c), calls 0x3c43f00
at 0x45fbe9f and advances by 344 at 0x45fbead. That callee loads the
deployer, spec, spots and full_name keys at the sites in census.json.
It addresses spots at +80 (0x3c43fee). These observations agree with
the TokenInfo stride and SpotMeta vector in
src/node115-first-party-byte-census/src/assets_wave3.rs.

0x45fbd30..0x45fc068 matches collect_seq over &Vec<TokenInfo>. The
layout witness serializes three representative fields solely to keep
a real out-of-line fallible serializer. Its 553 bytes differ from
the 899-byte callee. The spec field in that witness is just a string.
No claim about the element wire format or its full layout. The full
collector has 768 raw agreements and 768/768 equal outside 14 fields.
Both location and panic operands agree with the map writer. The Rust
control checks the stride, spots offset and empty to two-element arrays.

## Implementation and comparison

The matching library method is serde_core 1.0.229 Serializer::collect_seq
over a hybrid ring/tree iterator of pairs with serde_json 1.0.154
PrettyFormatter. probe/src/lib.rs adapts the MIT nested map model
from RE-001-node115-nested-map-pretty. Format the key through an
outlined u64 writer and derive Serialize on a newtype wrapping the
value. A NonZeroU64 value gives the same compiled writer. The two
witnesses count once. Plain u64 yields the same length with 197
differences outside its relocation fields. These probes establish
neither the original types nor a nonzero restriction.

For the map two locked offline builds give 1888 bytes, 1768 raw agreements and
1768/1768 equal outside 30 four-byte PC32, PLT32 and GOTPCREL fields
with addend -4. bodies.bin and bodies.json preserve the original
compiler sections and relocation descriptions. census.json records the
negative comparison, source offset, destinations, dynamic bindings and
helper checks. No other normalization. Frame programs agree and there
is no LSDA. Entry corruption and a shortened unwind range fail. A
one-bit change to each operand survives masking and changes its decoded
destination. The Rust test checks the empty tree, zero, 9999, 10000
and u64::MAX without running the target.

The 142-byte reserve and 322-byte itoa methods compare outside their
own relocation fields. The local key writer is 124 bytes versus 434.
The verifier separately checks the unplaced write_u64 object in
RE-002-node115-json-vec-integers-link against 0x37be790. All 398 bytes
outside its nine fields agree. The probe tree step tail-jumps to a
496-byte iterator versus 528 bytes in the node. The registered tree
iterator agrees on node offsets 184 and 186. Neither differing helper
gets credit here. Helper internals, transitive destinations, whole
ELF placement and exact application types remain open. Next trace
the enclosing record at the callers of 0x465ba50.

## Reproduce

Run from repository root on Linux x86-64 with Python 3.12, GNU c++filt
and Rust 1.95.0. The pair packet supplies the ELF reader, build and
binding checks. The release build uses ThinLTO, 16 codegen units,
optimization level 3, checked arithmetic, saved temporaries and v0
symbol mangling. Use fresh directories.

```sh
p=research/work-items/RE-001-node115-pretty-collections
d=$(mktemp -d work/integer-pair.XXXXXX)
export CARGO_BUILD_JOBS=2
CARGO_TARGET_DIR="$PWD/$d/test" cargo +1.95.0 test --locked --offline --manifest-path "$p/probe/Cargo.toml"
for run in a b; do
  python3 "$p/census.py" --build "$d/$run"
  python3 "$p/frames.py" "$d/$run" | diff -u "$p/frames.txt" -
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/register.py"
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

For initial generation add --write to the first census command,
run register.py --register and regenerate with make catalogue.
