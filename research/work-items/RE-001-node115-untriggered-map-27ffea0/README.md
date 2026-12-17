# RE-001 #3906 · Untriggered order map readers

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline 6e9fe88e9147c3c0e50693ec1a0b26f1543f1131.
Static analysis only. Which 224-byte order rows reach builder 0x2d9de90,
and do the signed cleanup tests survive a Rust rebuild?

## Evidence

All ranges are complete half-open .eh_frame extents in ELF virtual
addresses, attributed to map readers by [foundation ownership](../RE-001-node115-foundation-owner-evidence/functions.tsv).
The dispatch column gives the caller FDE start and direct call site.

| Access | Dispatch / call | Range | Raw equal | Equal outside fields |
|---|---|---|---:|---:|
| JSON array | 0x2d59440 / 0x2d59531 | 0x27d4000..0x27d4288 | 598/648 | 596/596 |
| MessagePack array | 0x18ed510 / 0x18ed6f3 | 0x27ffea0..0x2800241 | 870/929 | 869/869 |
| Copied bytes | 0x18ed510 / 0x18eda08 | 0x28010b0..0x280146c | 889/956 | 888/888 |

The JSON dispatcher is called at 0x22a2c3f. Its element reader at
0x1dd1840 calls 0x23fc1a0 at 0x1dd19e4. This decoder references
`TriggerOrder` at 0x23fc321 and `TrailingStopOrder` at 0x23fc42e.
The MessagePack dispatcher is called at 0x1a315f8 and 0x22a353f.
The array path reaches [the UntriggeredOrder tuple reader](../RE-008-alt-order-tuple-decoders/README.md)
at 0x19f7790 which calls 0x17ba230 at 0x19f7ef9. The byte reader at
0x2650050 references vtable 0x6434a50 for a two-element tuple.

Initial allocation caps at 0x27ffeba and 0x28010d3 are 0x1249,
floor(1 MiB / 224). The builder compares consecutive qwords 224 bytes
apart at 0x2d9dee0. Each reader references `duplicate key` at 0x5f7454.
The error cleanup function at 0x2778ed0 advances r12 by 224 at 0x2778f00.
Its paths load rsi from r12+0x60 or r12+0x58. At 0x2778f38 a signed
positive value branches to 0x2778f67. At 0x2778f65 a signed nonpositive
value skips the same block. That block scales the count by 32 for
deallocation. Both branches agree in the compiled vector drop.

## Implementation and comparison

[The probe](src/lib.rs) instantiates the shared [SmallMap reader](../RE-001-node115-foundation-smallmap-content-wave5/small_map/src/de.rs)
using Oid and [UntriggeredOrder](../RE-008-alt-order-tuple-decoders/harness/l/src/book.rs).
PerpMarket is a layout hypothesis. These three bodies alone do not distinguish
market types. The [spot probe](../RE-001-node115-spot-orders-27f5810/README.md)
checks the separate call chains from PerpDex and spot_books. The six-unit harness gives the required STT_FUNC extents.
A ten-unit exploratory build produced 635, 934 and 962 bytes in table
order and failed the length check.

Two builds in separate target directories reproduce three unique
relocation-qualified bodies, zero raw-identical and zero unmatched in
this selection. They agree on 2,357/2,533 bytes raw and 2,353/2,353
outside 45 four-byte PC32, PLT32 or GOTPCREL fields with addend -4.
[compare.py](compare.py) pins destinations, GOT pointees, memcpy GLOB_DAT,
unwind PLT and JUMP_SLOT, overflow Location and the dispatch calls.
The FDE instructions and 112 LSDA bytes match. An opcode mutation
fails comparison. A changed memcpy displacement passes byte masking
and fails the binding check.

Two genuine counterexamples pass byte masking. At 0x280e570 the element
reader is 0x1dc5ef0 and at 0x27f5810 it is 0x264f170. Both point to
growth slot 0x64e6890 and builder 0x2d9e0c0 instead of 0x64e67c0 and
0x2d9de90. The verifier asserts all three differences per range.
Neither is counted.

The called symbols for the three element readers and 0x2778ed0
match outside their relocation fields with census operand checks.
See [offline.log](offline.log) for hashes and counts. They receive no
extra credit. The builder symbol is 389 bytes against 557 in #115.

## Reproduce

From the repository root on Linux x86-64 with pyelftools, binutils
and locked dependencies available offline. Rust 1.95.0, ThinLTO,
opt-level 3, overflow checks, six codegen units for map_rows and one
for alt_state_decode. Neither target nor probe runs.

```sh
p=research/work-items/RE-001-node115-untriggered-map-27ffea0
bash "$p/check.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
for a in 27ffea0 2778ed0 2d9ded0 23fc321; do
  objdump -d -M intel --start-address=0x$a --stop-address=$((0x$a+352)) artifacts/node/115/hl-node
done
```

Regenerate with `python3 "$p/compare.py" "$deps" --write` using either
release/deps directory. Register via the census command with --register,
then make catalogue and python3 tools/byte_window_overlaps.py.
No gate change. Full wire types, callees, dynamic linkage,
CIE/personality and vtable identity remain open. Next isolate the
builder's duplicate-key drop and sort calls.
