# RE-012 #3921 · How does outcomeTemplates project each response row?

Info API on Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base c63211e846 with the [collector packet](../RE-012-info-outcome-templates-115/).
Static ELF VAs, exclusive ends. No captured program was executed.

## Evidence

Both paths of the 2,178-byte timed reader at 0x2a588d0 load a pointer
from context +0xb00 and inspect the map at pointer +0x1f8. Both scale
ring indices by 152. One path reads the stamp at context +0x118 after
collection. The two normal lock releases use xadd at +0x370 and +0x724.
The timed reader's three cleanup targets use the same stride but call a
different row destructor at 0x230d310. This remains an open edge.

The collector calls 0x2ee44b0 at 0x2ee593c and 0x2ee5aa5. The step
switches slices when the first is empty, advances by 152 in ring mode
or calls tree traversal 0x2f07960. Exhaustion stores the high bit alone
in the first word. Otherwise it copies an owned identifier and converts
the role at value +80 before copying two strings and the nested map.
There are six allocation and copy sites across the alternative paths.
On unwind the role is dropped at 0x2ee80e0. The collector drops the
pending output at 0x2ee7bc0 and its accumulated vector at 0x2ee9120.

[census.py](census.py) checks request arm 52 through the dispatcher
load at 0x2976a0d, table 0x64431f0 and the collector packet's nested
poll chain. The successful branch at 0x2973ee2 reaches response tag
54 at 0x2974b93. The selector subtracts two and slot 52 of 0x642598
reaches 0x2f01511. Wrapper 0x2ef49f0 calls array writer 0x2eb5000,
whose first and subsequent rows call 0x2ee2640. The normal response
cleanup 0x2f03a30 also drops 152-byte rows at 0x2ee7bc0.

| Output offset | Field | Writer evidence |
|---:|---|---|
| 0 | id | 0x2ee2677, base pointer passed at 0x2ee268b |
| 104 | role | 0x2ee26a8, through 0x2ebcbc0 to 0x2ee21c0 |
| 24 | name | 0x2ee26d6 |
| 48 | description | 0x2ee2700 |
| 72 | keywords | 0x2ee271b, helper 0x2ee4390 |

The role writer references standaloneOutcome with sideNames, question,
and questionOutcome with parent. The keyword writer passes through
0x2ebc750 and 0x2eb6a40 to 0x2ee2ce0. Its seven checked offsets at
0x642320 select dateTime, date, string, shortString, hlPerp, uInt and
uDecimal in order. The nested clone reads one byte at node +0x114
plus index and the first child at +0x120. A 64-bit value in the
collector probe gave +0x110 plus eight times index and child +0x170.

## Implementation and comparison

[rows.rs](rows.rs) reuses the MIT hybrid iteration model. The two
side names follow the array layout in
[the vote ordering probe](../RE-001-node115-alt-vote-ordering/src/action.rs).
Separate stored and output roles reproduce the second niche test after
cloning the array. A shared role type gives 1,226 bytes despite an
unchanged collector. The earlier tuple model gave 1,208 bytes and
different drop glue. This supports a role conversion and a flat owned
record. Original Rust type names and wrappers remain inferred.

Only **0x2ee44b0..0x2ee499a** receives new credit. Its complete
1,258-byte FDE and rustc symbol agree at 1,142 bytes raw and 1,258
after placement. Of 18 single-start FDEs of this size only one agrees
outside 30 four-byte RELA fields. The check validates symbol fragments,
types, zero placeholders and addends before writing destination or GOT
slot minus four minus field VA for PC32, PLT32 and GOTPCREL. Shifting
each edge by one fails. Flipping a bit at each offset survives placement
only in the 120 field bytes. The PC32 location at 0x6461750 contains
btree/map.rs line 306 column 46.

[bodies.bin](bodies.bin) preserves the unplaced iterator. [census.json](census.json)
records complete raw and placed bytes, FDEs, relocation destinations,
negative build, source hashes, checked data and wire references. Fifteen
other placements receive no credit. These include the earlier collector,
the vector cleanup at two addresses, and tree and deque helpers already
represented by other packets. The iterator CFI and LSDA call sites match.
Helper comparisons allow four trailing zero CFI bytes and require equal
LSDA site bytes. Linked unwind pointers, external allocator and panic
implementations, the complete timed caller and response writer chain,
and a full ownership denominator remain open. No gate change. Next
compare both timed paths of 0x2a588d0 with the same iterator model.

## Reproduce

Run at the repository root with cached locked dependencies and fresh
work directories. [build.sh](build.sh) pins rustc 1.95.0, optimization
level 3, overflow checks, 16 rlib and five ThinLTO staticlib codegen
units. [offline.log](offline.log) records versions and identical
manifests for two sets of 28 objects including the shared-role control.

```sh
set -eu
p=research/work-items/RE-012-info-outcome-projection-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum artifacts/node/115/hl-node
rustfmt +1.95.0 --check --edition 2021 "$p/rows.rs"
for d in work/i32A work/i32B; do
    bash "$p/build.sh" "$d"
    (cd "$d" && sha256sum -c rows.sha256)
    python3 -B "$p/census.py" "$d"
done
diff work/i32A/rows.sha256 work/i32B/rows.sha256
```
