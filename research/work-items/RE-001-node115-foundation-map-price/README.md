# RE-001 #3906 · Price values in two foundation SmallMap JSON visitors

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 17b489b508. Static analysis only. All ranges use ELF VAs
and exclusive ends. Can a typed build reproduce both 620-byte visitors
and the 1,638-byte value readers missed by the earlier price model?

See [the signed size comparison](SIZE.md) for the separate value call at 0x3753156.
[The follow-up build](READERS.md) tests its usize key, error positions and escape handling together.

## Observations

| Map visitor | Call bytes at +310 | Value reader | visit_seq | Expected | Switch |
|---|---|---|---|---|---|
| 0x375b2d0–0x375b53c | 0x375b406 e8453f7b00 | 0x3f0f350–0x3f0f9b6 | 0x3bd07a0 | 0x6474ed8 | 0x7bedc4 |
| 0x375f960–0x375fbcc | 0x375fa96 e895067b00 | 0x3f10130–0x3f10796 | 0x3bd0490 | 0x6474bb8 | 0x7beecc |

The earlier [wave 2](../RE-001-node115-foundation-small-map-json-wave2/)
model used opaque S8 readers for both operands. The typed build yields
the same caller bytes and distinguishes MapKey::deserialize_u64 at
field +151 (both call 0x3f4ca70) from a price value at +311. Following
the latter compiler relocation selects the full price body in each case.
Both callers also select the duplicate-key literal and the same overflow
Location at 0x647dd08. [offline.log](offline.log) contains the original
calls, all field offsets, compiler symbols, targets, FDEs and counts.

Both price readers call parse_integer 0x3ef2440 at fields +180 and +524.
For the first reader, JE at 0x3f0f411 leads to the parser error path.
Both dispatches check signed and unsigned tags. JS at 0x3f0f436 takes
the signed negative path. JNS at 0x3f0f590 returns to 0x3f0f43c for
the shared nonnegative test. Both fallbacks reach 0x3f0f831 and select
the same Expected table used for the other invalid type. Each table's
RELATIVE slot at +24 selects 0x3c4cea0 with the NonZeroU64 for PxPriv
template. The visit_seq field +168 independently agrees with the table.

The signed conversion error (0x3bd0080), signed zero (0x3bd00d0) and
unsigned zero (0x3bd0860) all call 0x46f3350. The first two have equal
instructions outside relocations. Their Display slots and format strings
separate them. These checks constrain the visitor paths. They do not
establish that the JSON parser can emit every input tag and value.

## Build and comparison

[build.sh](build.sh) extends the MIT wave 2 model with [price.rs](price.rs)
adapted from [the price probe](../RE-002-i3929-elf-price-readers/build.sh)
and [RE-004](../RE-004-node115-priv-qty-visitors/). It puts two price
types and a u64 newtype in the pairs crate. The consumer retains the
specialized error helpers and drop users. The scratch lock uses only
local crates, serde 1.0.229 and vendored serde_json 1.0.152 with an
explicit path remap. Rust 1.95.0, LLVM 22.1.2, O3, overflow checks,
ThinLTO and four consumer codegen units. No executable runs. The name
Market, wrapper names, default of one, extra users and crate partition
are probe choices. Neither public wrapper identity nor an original
build graph follows from the matches.

A bare u64 key and consumer-local price types gave 587-byte visitors
and 1,598-byte prices at 16 units. Keeping the error specializations in
pairs at four consumer units gave 1,642-byte prices with indirect calls.
Moving those users into the consumer yielded the comparisons below.
The 1,598-byte reader at 0x269c7a0 fails the final model.

Two clean builds reproduce [records.json](records.json), [body.bin](body.bin)
and the log. Both price symbols produce one distinct unplaced body.
The two disjoint price FDEs give 2,957/3,276 bytes raw, 2,940/2,940
outside 84 four-byte PC32, PLT32 or GOTPCREL fields with addend −4.
Only these two intervals are candidates in fp-assets, following the
[earlier PxPriv allocation](../RE-002-i3929-elf-price-readers/).
The two foundation callers give 1,142/1,240 raw and 1,128/1,128
outside 28 fields. They retain their original registrations.

[check.py](check.py) adapts the earlier price comparator. It checks
each operand against an instruction boundary, reconstructs both
33-entry switch tables and compares 136 bytes in two Expected tables
and three panic Locations with five RELATIVE slots. It rejects shortened
bodies, opcode flips, shifted tables and literals, wrong addends and
missing data relocations. A low-bit change in each of six masked
fields per reader passes masking and changes the decoded destination.
The alternative price body passes the code mask but selects the wrong
table. Neither wrapper assignment is unique from instruction bytes.

## Gaps

The two callers and two readers have matching frame comparisons.
Of 20 distinct code matches, 19 frames agree and 0x141e3a0 differs in
padding. The key helper is 175 vs 184 bytes. The log also gives eight
other mismatches, including both sequence visitors (258 vs 192),
parse_integer (391 vs 390) and parse_str (1,069 vs 619). The checker
recompares separate registered builds for these nine helpers. Six
are raw equal, three qualify outside relocation fields. The combined
build still misses them. The remaining map calls, transitive helper
operands, LSDA, allocator and integrated link remain open. No gate
or whole-component denominator changes. Next isolate the extra
sequence visitor code and the MapKey error-tag return.

## Replay

Run from repository root on Linux x86-64 with Python 3.12 and Capstone 5.
Use fresh output paths. The comparison mode works before registration.
Use --check in its place to require the registry and its pins.

```sh
set -eu
p=research/work-items/RE-001-node115-foundation-map-price
(cd "$p" && sha256sum -c MANIFEST.sha256)
for out in work/mapPriceA work/mapPriceB; do
    bash "$p/build.sh" "$out"
    python3 -B "$p/check.py" "$out" --compare > "$out.log"
    cmp "$p/offline.log" "$out.log"
done
python3 -B tools/byte_window_overlaps.py
python3 -B -m pytest -q tests/test_foundation_small_map_json_wave2_115.py
```
