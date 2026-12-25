# RE-012 #3921 · Do the two L4 builders match with the map in a separate crate?

Info API, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base dec765f616. ELF VAs, exclusive ends. Two complete FDEs,
zero raw-identical, two relocation-qualified, zero unmatched. No gate request.

## Observations

| Builder | FDE | LSDA | Raw equal | RELAs | Placed |
|---|---|---|---:|---:|---:|
| Spot 0x23dc4e0..0x23dcd7d | 0x1107adc | 0x21880c | 2122/2205 | 22 | 2205/2205 |
| Perpetual 0x23dcd80..0x23dd654 | 0x1107b30 | 0x218868 | 2175/2260 | 23 | 2260/2260 |

The E8/E9 scan and caller decode find spot at 0x2c6ecf3 and
0x2c6ee03, perpetual at 0x2c6ed4d and 0x2c6ee5d. The two sides at
book +0xa8 and +0xc8 feed 0x22ef790 or 0x22ef4c0. The third vector
walks the account map at +0xe8 and the order map at account +32.
Both ring and B-tree paths agree, including the 112 and 224 byte
ring strides and 88 and 216 byte value sizes. The outer key adds
20 bytes to each 200-byte entry. Spot calls 0x23e02c0. Perpetual
copies the key before comparing the low dword at 0x23dd47d.
Equality to 2 advances by eight and calls 0x23de9f0. Other tags
reach 0x23ddd90 with the market word from book +0x110.

## Build and comparison

The [single-crate experiment](../RE-012-info-l4-builders-115/)
left 713 placed bytes unequal in perpetual and spot three bytes short.
[build.sh](build.sh) moves the unmodified generic iterator and map
definitions from that MIT source into maps.rs and imports both types.
The map crate uses two codegen units and the consumer three. Both use
rustc 1.95.0, checked overflow, edition 2024, -O and the prior split
configuration. Only the sysroot and the existing MIT row projection
are required. These are compilation probes, with no linking or execution.
The crate boundary explains a code generation difference. The original
module organization and build flags remain unknown.

The standalone consumer matches both code bodies but its final spot
FDE has four additional zero CFI bytes. Exporting the existing side
pair separately via [side.rs](side.rs) leaves the compared body bytes
unchanged and yields exact 84-byte FDEs for both. The common 32-byte
CIE at 0x103d604 matches after placing the personality reference.
The two 92-byte LSDAs match raw. The comparisons check all 14 ranges
per body and the three nested cleanup panic destinations. The side
projection has no separate window.

[census.py](census.py) verifies complete STT_FUNC sizes and complete
target FDEs. Each of 37 calls and eight RIP-relative Location loads
has one four-byte object relocation. Placement uses S + A − P with
addend −4 for PLT32, GOTPCREL and PC32, using the direct target,
GOT slot or Location address respectively. No other bytes are masked.
The two shared 24-byte Locations at 0x642fbc0 and 0x642e318 agree
after binding the absolute path pointers to 0x43a956. The 95-byte
navigate.rs path and following zero agree. [census.json](census.json)
preserves the full source and target bytes, field symbols and targets,
dynamic addends at image base zero, frame data and cleanup routes.
[bodies.bin](bodies.bin) contains only unplaced compiler output.

Only one of five 2,205-byte FDEs and the sole 2,260-byte FDE match
outside their respective fields. Flipping the low bit of each of
4,285 non-field bytes and shifting each of 45 destinations by one
independently break equality. The tag-1 control changes only perpetual
+0x6ff and leaves spot intact. The branch walk checks 0, 1, 2, 3 and
0xffffffff without asserting that all tags are valid inputs.

## Limits

The external Rust declarations are call boundaries. Placement is per
site. In particular the same levels symbol corresponds to two target
collectors and the same vector drop symbol corresponds to 0x2314e30
and 0x243acd0. These bindings do not describe a single linker symbol
map. A shared helper or data object earns no new credit here.
The [collectors](../RE-012-info-collector-order-115/) each still have
nine residual bytes. No direct vtable use was seen. Concrete types,
external linkage, indirect callers and the component denominator
remain open. Next compile the side collectors against the same
separate map crate and check the tree initialization at +0x49.

## Reproduce

Run at repository root with fresh output paths. [offline.log](offline.log)
gives versions, inputs and both runs. Remapping the build directory
to l4 also makes the map archive metadata reproducible.

```bash
set -eu
p=research/work-items/RE-012-info-l4-cross-crate-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
make fde-index
rustfmt +1.95.0 --edition 2024 --check "$p/side.rs"
for d in work/i154/E work/i154/F; do
    bash "$p/build.sh" "$d"
    python3 -B "$p/census.py" "$d"
done
for f in work/i154/E/{libmaps.rlib,{main,control,alone}/*.o}; do
    cmp "$f" "work/i154/F/${f#work/i154/E/}"
done
```
