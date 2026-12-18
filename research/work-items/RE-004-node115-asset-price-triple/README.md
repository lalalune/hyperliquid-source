# RE-004 #3908 per-asset triple lookup

Assets, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base d5b0cb6e8f. This follows the map passed into the
[quantity mark pass sink](../RE-004-quantity-mark-pass-115/README.md).
The question is how the sink's collector builds each 60-byte row.

## Observations

All addresses are ELF VAs. The direct branch scan of .text (E8/E9, decoded
from the enclosing FDE start) finds the call at 0x2c51483 from 0x2c509b0
to 0x236a120. The collector multiplies the dex word at +80 by 10,000,
adds the current index with overflow checks and passes the resulting
key by address at 0x236a217. Its call enters [0x22e44c0,0x22e4810).
The collector advances the result pointer by 60.

* The callee reads four pointers at +0,+8,+16,+24. The second points
  to the shared u64 key. Three independent lookups use the other pointers
  in that order. Even a miss continues to the next lookup.
* A first word of 2^63 selects a tree. The root and height are at +8
  and +16. Each node supplies a u16 count at +0x112, unsigned keys
  starting at +0xb8, child pointers at +0x118 and 16-byte values at +0.
* Otherwise the first word is capacity. The three direct calls at
  0x22e4569, 0x22e4650 and 0x22e46c7 target [0x24c7070,0x24c718c).
  A success still requires index < length (+24). The code adds the
  head (+16), subtracts capacity once on wrap, then reads 16 bytes at
  buffer (+8) + 24 * physical index + 8.
* At 0x22e47d5 the function writes three u32 presence tags at 0,20,40
  and 16 bytes immediately after each tag. Payload bytes on a miss are
  unspecified. No indirect calls, vtables or external data references
  occur in either compared body.

## Implementation and evidence

The independent std-only Rust probe uses a sorted VecDeque or BTreeMap.
Price is a four-word layout carrier. Decimal interpretation is plausible
from the upstream conversion, but neither numeric type nor the meanings
of the three maps follow from this copy operation alone.

Two rustc 1.95.0 builds with four codegen units give identical results.
Forcing Map::get to inline in an exploratory build changed the register
allocation. The full object symbols and target FDEs give these results.

| Start | Raw equal | Equal outside relocations | Credit |
| --- | ---: | ---: | --- |
| 0x22e44c0 | 839/848 | 836/836 | one assets window |
| 0x24c7070 | 284/284 | 284/284 | existing shared search only |

The only masks are three R_X86_64_PLT32 fields at +0xaa,+0x191,+0x208,
four bytes each with addend -4. All bind the same compiled search symbol.
Placing S+A-P reproduces every target byte. Both CIEs agree with their
object counterparts. FDE range and CFI agree after excluding lengths,
CIE pointers, start addresses and trailing zero padding. Neither has an
LSDA. The same-size FDE scan finds one additional triple at 0x5362120
calling 0x57f6910, one of 15 raw copies of the search. See the
[ring map study](../RE-009-quantities-ring-map-115/README.md).
No duplicate credit for any copy.

[census.json](census.json) records both extents, raw frame bytes, callers,
hashes, relocations, differing offsets and twin sets. [bodies.bin](bodies.bin)
contains only compiler output. Opcode damage and truncation must fail.
Each one-bit call displacement edit passes masking and fails placement.
Boundary tests exercise empty maps, a wrapped ring, interior and absent
keys, multilevel trees, u64::MAX, map order and layout.

## Reproduce

From the repository root on x86-64 Linux with Python 3.12.3, pyelftools
0.33, Capstone 5.0.7 and rustc 1.95.0 (LLVM 22.1.2). Only the independently
compiled tests execute. The comparator and registration code adapt the MIT
pair-indices and perp-twap-trigger packets.

```sh
p=research/work-items/RE-004-node115-asset-price-triple
mkdir -p work/i33
python3 "$p/census.py"
rustfmt +1.95.0 --check --edition 2021 "$p/marks.rs"
rustc +1.95.0 --edition=2021 --test -O -C overflow-checks=y "$p/marks.rs" -o work/i33/tests
work/i33/tests --test-threads=1
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x236a120 --stop-address=0x236a2d3 artifacts/node/115/hl-node
```

[offline.log](offline.log) records the comparison and tests. To regenerate,
use `python3 "$p/census.py" --generate`, then `python3 "$p/register.py"` and
`make catalogue`. No gate requested. The original build graph, global
layout and the sink remain open. Next compare the collector at 0x236a120,
including the allocation failure branch and cleanup.
