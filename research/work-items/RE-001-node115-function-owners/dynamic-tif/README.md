# RE-001 #11362 · Dynamic optional time in force

Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference f00aaa6bfb03b4c52d03ea4b3193ee0ce6fe956c. Scope is this folder.

## Evidence

Propose one foundation / vendored-crates window for the historical unknown
0x260f420..0x260f550 (ELF VAs, FDE 0xd2edc8). This is the dynamic
rmp-serde 1.3.0 optional Tif field for a borrowed fallible writer.
Orderbook and info-api share it. The inferred original symbol is unconfirmed.
The existing fixed-key 0x44f83e0 comparison has a different writer and size.

The call at 0x25db9f9 passes t and +269. The L4 order call at 0x25dde4d
passes tif and +165. In named mode a failed key write returns before the
tag load. Tag 5 appends nil, including the fallible capacity path and
allocation error 0x2600000003. Other valid tags tail-jump to the registered
orderbook Fam46 at 0x25da920. Refine that label to Tif, no second window.
The object table, five strings and all three write_str edges agree for
Alo, Ioc, Gtc, FrontendMarket and LiquidationMarket in discriminant order.

## Reproduce

Run from repository root with Rust 1.95.0, Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33. Only local crate sources and cached dependencies are used.
build.sh takes the allocator and imports from RE-001-i3929-tif-option-field,
the manifest and lock from RE-007-i3920-tracker-bool-field and the writer
from vendored rmp-serde (MIT license copied into each temporary build).
probe.rs supplies the independent call shape. No node execution.

```sh
d=research/work-items/RE-001-node115-function-owners/dynamic-tif
for out in work/tifa11362 work/tifb11362; do
    bash "$d/build.sh" "$out"
    python3 "$d/replay.py" "$out" > "$out/result"
    cmp "$out/result" "$d/offline.log"
done
```

## Comparison and limits

Plain Vec produced only 175 bytes in exploration. Both fresh borrowed
builds gave identical offline.log, including raw compiler bytes and complete
target listings. The adapter matches 288/304 raw and 304/304 after placing
four PLT32 fields at +36, +128, +206, +291. It alone matches the fixed
bytes among indexed same-length FDEs. Tif matches 135/165 raw and 165/165
with six PC32 and three PLT32 operands. Three FDEs match those fixed bytes.
The tail destination and data distinguish this instance. Every placement
uses S minus field VA minus four, except the five table entries which use
the object section addends relative to the table. No other masks. Flipping
bit zero separately in all 469 target bytes broke placed equality.
.text offset is VA minus 4096, .rodata offset equals VA.

No full parent comparison, CFI equivalence, transitive allocator proof,
indirect caller census or integrated build. No gate request. Next compare
the adjacent optional Cloid using the same borrowed writer.
