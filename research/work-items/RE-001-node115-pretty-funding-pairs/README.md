# RE-001 #3929 · Pretty funding pairs, gas fee and compact price events

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 9037a213cd. Foundation allocation, dependency vendored-crates.
Static analysis of four empty-attribution S3 residuals. No gate request.

## Evidence

ELF virtual addresses, ends exclusive. census.json preserves raw bytes,
comparison offsets, symbols, decoded caller contexts, operand bindings,
frame programs and direct helper comparisons. Each source is a complete
post-ThinLTO function matching a complete .text FDE.

| FDE | Direct callers at | Raw | Outside relocations |
| --- | --- | --- | --- |
| 0x4ffbce0..0x4ffbf6c | 0x5b00bb3 | 602/652 | 596/596 |
| 0x502c2a0..0x502c52c | 0x5099735 | 602/652 | 596/596 |
| 0x506f0e0..0x506f36e | 0x51ce519 | 612/654 | 602/602 |
| 0x50750d0..0x5075167 | 0x5b628e9, 0x5b62bca, 0x5b62e76 | 129/151 | 127/127 |

The first two are serde_core Serializer::collect_seq. Both load the
pointer and count at +8 and +16 and loop with stride 24, handing the
element routine pointers at +8 and +16 within the bucket. Both emit
brackets and include a separate empty path. Their unlinked bytes are
identical. Their first relocations name different functions.

* The caller 0x5b00ae0 loads override_impact_usd from 0x93e64c and
  calls 0x510d230 before 0x4ffbce0. Element writer 0x510d930 calls
  0x54282a0 and 0x4dfe400, both unsigned decimal loops comparing
  against 10000. The harness uses IndexMap with two u64 newtypes.
* The same caller uses 0x50996f0 for perp_to_funding_multiplier,
  perp_to_funding_interest_rate and perp_to_funding_clamp at offsets
  0x48, 0x90 and 0xd8. Their names start at 0x93e69e, 0x93e6b8
  and 0x93e6d5. That entry routine calls 0x502c2a0. Its element writer
  0x510d4b0 calls 0x54282a0 and 0x5113ed0. The latter masks the sign,
  compares against 0x7ff0000000000000 and writes null for nonfinite
  values. The f64 probe reproduces this 593-byte helper outside its
  relocation fields. The probe follows each sequence symbol to the
  corresponding pair and scalar writers before selecting it.

The remaining two are serde_core SerializeMap::serialize_entry.
The compact writer receives events at 0x91fcba. It writes a colon and
opens an array, calls 0x51cccc0 on the first record and each subsequent
record, and advances 200 bytes. The event helper passes update_class
at +0xc0, mark_px_inputs at zero, spot_px_inputs at +0x20 and
external_perp_px_inputs at +0x40. It passes +0x60 to 0x520a0a0 for
oracle_pxs. The class writer 0x50983d0 references Normal and Fallback.
compact.rs models these offsets. The input and oracle arrays supply
width and alignment only. The 365-byte event serializer and 552-byte
escape helper match outside their own relocation fields.

All three pretty fee sites in 0x5b62270 use maxFeePerGas at 0x93e4b2
and pass the address of a reference to offset 0x50. After the colon and
space, 0x50750d0 dereferences its argument before calling 0x4f00530.
The latter copies 16 bytes with movaps. Its unwrap Location at
0x649fc48 names z_vendor/ruint/src/support/serde.rs line 48 column 10.
Converting a u128 to ruint U128 in the model reproduces the 283-byte
helper outside its relocations. Passing the bare reference instead
of a derived wrapper produced 155 bytes for the entry in exploration.

## Comparison and limitations

Two clean builds per mode agree. Across 2109 bytes, 1945 agree raw
and all 1921 non-relocation bytes agree. No full body is raw equal.
There are three distinct unlinked bodies in bodies.bin. Both sequence
sites share offset 654. Only the 47 four-byte compiler PC32, PLT32
and GOTPCREL fields with addend -4 are masked. Each recorded destination
is checked. Flipping a bit in each displacement breaks the destination
check even though masked comparison still passes. A bit change at every
other byte individually fails comparison. The CFA programs and CIEs
agree without LSDA. Shortened frames fail. The 142-byte reserve helper
also matches outside relocations. No helper or caller credit here.

The field names and strides support the proposed types without uniquely
identifying them. In particular the pair writers differ in size at
0x510d930 (961 vs 1388) and 0x510d4b0 (978 vs 1147), as does the key
writer 0x510d230 (522 vs 520). Next isolate these tuple inlining choices.
Transitive destinations, final data and vtable placement, full unwind,
runtime behavior and whole-ELF identity remain open.

## Reproduce

Run from repository root on Linux x86-64 with Python 3.12, Capstone
5.0.7 and the locked Cargo cache. census.py uses temporary copies under
work/, rustc 1.95.0 (59807616e), opt-level 3, ThinLTO, checked overflow,
16 probe units and -C save-temps. The harness uses indexmap 2.7.1,
serde 1.0.229, serde_json 1.0.154 and ruint 1.21.1. Original licenses
apply. Only inlining attributes change in temporary dependency sources.
Both modes outline format_escaped_str_contents. Pretty mode also
outlines serialize_key and serialize_element and inlines the Uint
serialization chain. These are experimental choices. No executable runs.

    D=research/work-items/RE-001-node115-pretty-funding-pairs
    (cd "$D" && sha256sum -c MANIFEST.sha256)
    python3 "$D/census.py" work/funding-pairs-repro --build
    python3 "$D/register.py"
    python3 tools/byte_window_overlaps.py
    python3 -m pytest -q tests/test_register_census_delta.py tests/test_byte_window_overlaps.py tests/test_fde_extents.py tests/test_byte_windows_io.py
    make verify catalogue-check

Use a fresh build directory. For initial generation add --write to the
census and --register to registration before make catalogue.
