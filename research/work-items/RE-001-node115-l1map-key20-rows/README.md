# RE-001 #3906 · How does 0x4db3300 reject duplicate 20-byte keys?

Foundation, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree e8398345f8. One complete first-party L1Map constructor
comparison. No gate change.

## Observations

The mapped inventory marked 0x4db3300 and 0x4dbba70 as bracketed and
the owner evidence assigned both the same shape. The replay decodes
the target FDE [0x4db3300,0x4db351b) in .text, file offsets
[0x4db2300,0x4db251b). It confirms direct calls from 0x597df3b,
0x59c83c3 and 0x5994b75 by disassembling from their enclosing FDE
starts. Indirect callers remain unknown.

At 0x4db3349..0x4db3379 the code compares unaligned 16-byte blocks
and four more bytes at offsets 16 and 128. The two PCMPEQB results
are combined with PAND before PMOVMSKB and comparison with 0xffff.
The rows are 112 bytes apart. On equality, the routine writes
0x8000000000000001 and loops through 0x5b0b0a0 at 0x4db33ad, calling
the same destructor from the landing pad at 0x4db34ec. Otherwise,
after exhausting the pairs, it takes the tree path through 0x5154b00
above 64 rows or shrinks a ring via 0x5801e20. Inputs of length
2 through 20 use 0x53ec200 with a memcmp import. The longer sort
uses the slot at 0x64e84e0.

In the rejection loop the row destructor adds 88 before calling
0x5242f10. It then checks the capacity at +24 and scales by eight,
and discriminates the field at +56 by overflow on negation. One
branch tail-calls 0x52490a0 with row+64. The other calls 0x585df00
with row+56 and frees storage at a stride of 224. These operations
also occur in the separately compiled cleanup at 0x57d7130.

## Inference and implementation

[rows.rs](rows.rs) specializes the independent constructor from
RE-001-node115-alt-l1map-bulk with the prior alt-l1map-insert map
and the V200 layout from RE-002-node115-sysroot-residual-census,
harnesses/rsc5_dequemap_d. A named value holding a BTreeSet, a deque
and a nested map in that declaration order gives the observed offsets
and drop order. These are layout witnesses. Neither the application
types nor the inner Result variants are uniquely identified.

Two clean rustc 1.95.0 ThinLTO builds agree on the comparison records
and object bytes. For 0x4db3300, 490/539 bytes agree raw and 483/483
agree outside 14 four-byte PLT32 or GOTPCREL fields. The replay checks
zero source fields, -4 addends, symbol roles, opcodes and every resolved
operand. It checks CIE and FDE instructions allowing trailing zero
padding, personality, resume stub, import identities, relative slot
addends and all 60 LSDA bytes. See [offline.log](offline.log) and
[census.json](census.json) for raw counts, extents, hashes and operands.

The control at 0x4dbba70 agrees only with six changed operands. It
points twice to 0x5b0b170, and uses 0x5157680, 0x64e8370, 0x4deb140
and 0x4ded3f0. The replay rejects it with the primary destinations.
Grouping the two final fields into a nested pair instead produces
589 bytes. Truncation, extension and one bit flip at every byte
position fail for every qualifying comparison.

Sixteen distinct helpers qualify (3,271/3,583 raw and 3,215/3,215
outside 92 fields). Vector drops at 0x4deb090, 0x51b43f0 and 0x5b0fae0
share one comparison in this total. This packet adds no windows.

## Comparison with the registered copy

At c6f0aa41fc the #11355 entry for 0x4db3300 reuses 0x3cb2d50.
The independent build gives the same constructor body hash and field
positions. This packet checks the calls that the copy analysis marked
as different. The table lists operand offsets from the constructor
start and the raw comparison for each destination in this build.

| Offset | Earlier callee | Callee at 0x4db3300 | Raw bytes |
| --- | --- | --- | --- |
| +0xe6 | 0x3885e90 | 0x5154b00 | 357/401 |
| +0x1ca | 0x3cf6e90 | 0x4ded390 | 71/86 |

The [cross-check](../RE-001-node115-l1map-address-nonce/differing.py)
decodes these direct calls in both bodies and requires the local
relocation symbol to name the compared helper. It uses the offsets
from `differing_fields` in
[the copy evidence](../RE-001-node115-exact-copy-registration/differing.json).
Other pairs with different addresses can have equivalent referents.
No new coverage is claimed.

## Reproduce

Run at the repository root on x86-64 Linux with Python 3.12.3,
Capstone 5.0.7, pyelftools 0.33 and rustc 1.95.0. The log lists
the compiler commands, including overflow checks, opt-level 3,
16 codegen units and the composite-rows allocator driver. Direct
rustc build. Only the independent Rust tests execute. They exercise
field offsets, ownership on duplicate rejection, every key byte,
sort and representation boundaries including 0, 1, 2, 20, 21, 64 and 65.

```sh
p=research/work-items/RE-001-node115-l1map-key20-rows
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/census.py"
python3 -B research/work-items/RE-001-node115-l1map-address-nonce/differing.py
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

Regenerate the comparison with census.py --write.

## Remaining gaps

Equal extents alone leave 0x5242f10 (692/730 raw), 0x51dff70
(139/938) and 0x59d0f40 (161/188) unqualified. Source/target extents
differ at 0x5963650 (252/233), both long sorts (235/252) and
0x4d140c0 (5910/3278). Next test BTreeMap append and iterator-drop
inlining contexts for the latter bulk builder. Transitive calls,
allocator implementation, other data and vtables, final placement
and whole-ELF identity remain open.
