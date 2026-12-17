# RE-001 #3906 · Nested archive precompile map sequence visitors

Foundation, Linux x86-64 node #115, ELF VAs in artifacts/node/115/hl-node.
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source baseline c162a4ab1ecaa092dd566348d236dfde4fc0c585. Static only.

The [archive payload packet](../RE-009-node115-archive-block-payloads/README.md)
traced the two array readers and their key/value shapes. Its comparisons covered
field identifiers. Can the same Rust map implementation account for both
sequence dispatches at **each** nesting level, including their cleanup?

## Evidence

The caller in each row calls the reader directly at the indicated instruction.
Each end is exclusive and comes from the FDE PC range, checked against a complete
post-ThinLTO STT_FUNC. The outer tuple reader calls the inner dispatcher at
0x1950832. The two paths at each level share growth, build and drop targets.

| Level and path | Caller / site | Reader range | Element reader | Raw bytes equal |
|---|---|---|---|---|
| Outer array | 0x18c9bc0 / 0x18c9da3 | 0x27fb8e0..0x27fbbdc | 0x19505d0 | 701/764 |
| Outer bytes | 0x18c9bc0 / 0x18ca0b8 | 0x27d3ce0..0x27d3ffe | 0x264b790 | 728/798 |
| Inner array | 0x1bca080 / 0x1bca263 | 0x27dbb20..0x27dbec6 | 0x1c35ed0 | 871/934 |
| Inner bytes | 0x1bca080 / 0x1bca578 | 0x2813940..0x2813cda | 0x264dc40 | 851/922 |

The outer builder 0x2da77c0 compares 16 + 4 bytes at 56-byte spacing.
Pair cleanup at 0x277b6d0 reads the nested map at +24. Inner builder
0x2dabca0 receives 88-byte rows. Cleanup at 0x2776e10 calls through
a table at +32, tests the result tag at row offset 40 and conditionally
releases another buffer. Capacity clamps 0x4924 and 0x2e8b correspond
to floor(1 MiB / row size). All four reference "duplicate key" at
0x5f7454 and 0x18bdb30. The byte paths check iteration count overflow
and reference Location 0x642e2b8, serde_core/src/de/value.rs line 1096
column 17. They instantiate a tuple visitor on an individual byte.
This dispatch can reject the byte and does not establish valid byte input.

## Reproduce

From the repository root with binutils, Python and pyelftools on Linux x86-64,
run the following. The probe uses only path-patched dependencies, Rust 1.95.0,
opt-level 3, 16 codegen units, overflow checks, thin LTO and tikv-jemallocator.
check.sh records the exact Cargo commands and compares two fresh build directories.
No probe or captured executable runs.

```sh
p=research/work-items/RE-001-node115-precompile-map-27fb8e0
bash "$p/check.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
python3 tools/byte_window_overlaps.py
readelf -Wr artifacts/node/115/hl-node | grep _Unwind_Resume
for a in 2da77c0 277b6d0 2dabca0 2776e10; do
  objdump -d -M intel --start-address=0x$a --stop-address=$((0x$a+192)) artifacts/node/115/hl-node
done
```

To regenerate the packet use replay.py DEPS --write with the release/deps
directory from check.sh. Register with the same census.py command using
--register in place of --verify and run make catalogue.

## Implementation and comparison

[src/lib.rs](src/lib.rs) instantiates the repository's [SmallMap visitor](../RE-001-node115-foundation-smallmap-content-wave5/small_map/src/de.rs)
with a 20-byte address layout and the input/result field order of
src/node115-db/archive-block/wire.rs. An exploratory binary-only build with
plain integer inner rows emitted 882 bytes for the outer array and inlined
cleanup. The separate library and bytes-backed input and result types reproduce
the observed split. The address is a layout representative. The probe does
not establish wire equivalence for address or bytes deserialization.

[census.json](census.json) records hashes, source offsets into bodies.bin,
raw difference offsets, exact relocations, target bindings and unwind data.
[offline.log](offline.log) records the rebuilds. Of four selected bodies,
zero match raw, four qualify and zero are unmatched. 3,151/3,418 bytes
match raw and 3,146/3,146 outside 68 four-byte PC32, PLT32 or GOTPCREL
fields with addend -4. Each target displacement and each relative GOT
pointee is pinned. The unwind PLT at 0x63f0a50 uses 0x64ee178 for
_Unwind_Resume. The 272 LSDA bytes agree. The CFI instruction streams
agree allowing extra trailing zero DW_CFA_nop padding in the object.
CIE linkage, encoded addresses and the personality are outside this comparison.

The verifier rejects a changed opcode and a redirected allocation even
though masking alone accepts the latter. A shorter or extended body fails
the FDE and symbol length check. Three other 764-byte and five other
798-byte candidates share the instruction pattern but have different
helper destinations. All eight are excluded. No address receives duplicate
credit. Helper implementations, allocator semantics, actual vtables, original
source types and the complete foundation denominator remain open. No gate
change. Next compare the two tuple element readers and their nested dispatch.
