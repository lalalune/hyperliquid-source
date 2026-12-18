# RE-006 #3915 · Original size update on a resting book order

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree `fe3cb2e3e6`. Coordinates are ELF virtual addresses. This
closes the [mapped inventory](../RE-006-node115-orderbook-mapped-inventory/inventory.tsv)
lead at 0x23ddcc0. The emitted code comes from lib.rs and Cargo.lock here.

## Observations

Within the paired spot operation 0x2c22790..0x2c25154, the test of R12B
bit zero at 0x2c24420 skips to 0x2c24438 when clear. Otherwise R13,
[RSP+0x60] and R15 supply the three arguments at 0x2c24433. The direct
call enters 0x23ddcc0..0x23ddd8d. records.json preserves this call site,
the two complete FDE hashes and every differing byte offset.

* The setter reads length +0x10. Zero exits. One compares the key at
  entry +8. For multiple entries the code multiplies the key modulo
  2^64 by 0xf1357aea2e62a9c5 and rotates left 20 before the probe.
* The entry value at +16 of a 24-byte entry indexes a second vector.
  The checked map entry access can panic. A slab index at or above
  [book+0x90] instead returns quietly. The slab base is [book+0x88].
* The tag at slot +0 is a dword. Only tag 2 suppresses the write at
  0x23ddd69. An occupied slot gets the incoming RDX at +0xe8 without
  another owner or key comparison. Stride is 0x110. The field name
  follows the [BookOrder formatter layout](../RE-006-node115-stream-e1-thinlto-byte-matches/README.md).
  The setter itself establishes the store and guards. R15 provenance
  across every caller path remains open.

## Comparison

One new orderbook window, 194/205 bytes equal raw, 193/193 outside three
four-byte RELA fields. No raw-equal body, one relocation-qualified body,
zero unmatched in this one-function comparison. No operand placement.
All object fields are zero and all three addends are -4.

| Instruction | Binding |
| --- | --- |
| 0x23ddd25 | PLT32 to IndexMapCore::get_index_of at FDE 0x26f5c10 |
| 0x23ddd7a | PC32 to Location 0x644ac08, indexmap/src/map.rs line 762 column 26 |
| 0x23ddd87 | GOTPCREL to 0x64df620, RELATIVE to panic_bounds_check at FDE 0x1680cbf |

The already registered vendored dependency 0x26f5c10..0x26f5d04 is a
cross-check only. Its eight references include three distinct hashbrown
panic Locations. The verifier follows the source filename relocations and
target RELATIVE addends and checks the package path, line and column.
Build roots differ. The target vendor tree omits the indexmap version.
No equal data bytes or original dependency lock are claimed. The extra
default-hasher lookup in lib.rs allows rustc to share the probe across
hash builders. It has no comparison claim.

An initial single-consumer build inlined the probe (358 bytes), and two
uses of the same map shared the outer lookup instead (109 bytes).
hashbrown 0.15.4 gave different panic lines. The locked 0.15.2 build
agrees on all four probe Locations. The original size name is an
inference and this projection does not establish a full Book ABI.

## Evidence

Run from the root with Rust 1.95.0, GNU c++filt, Python and pyelftools.
The verifier builds twice in fresh target directories with release overflow
checks, one codegen unit, PIE and v0 symbols. It checks all 11 bindings
and rejects 44 mutations including changed targets, prefilled fields and
a sibling Location. Rust fixtures cover misses, tags, a stale ID and
out-of-range indices. No captured execution or identity gate change.

```sh
d=research/work-items/RE-006-i3915-orderbook-orig-size
python3 -B "$d/verify.py"
CARGO_TARGET_DIR="$PWD/work/size-tests" cargo +1.95.0 test --offline --locked --manifest-path "$d/Cargo.toml"
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
```

See offline.log, setter.bin, probe.bin and records.json. Next, trace the
two child-order cancellation loops reached from 0x2c26ca0.
