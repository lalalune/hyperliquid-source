# RE-002 · Book drop on Exchange deserialization errors

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF virtual addresses. Reference 7d2f6c337a.

## Why the two vector loops differ

The Exchange byte visitor at 0x185f330 consumes 0x120-byte rows at
0x185f7fa and 0x1862f1c, both calls to 0x22fb890. The upper visitor
at 0x2fe66b0 has a different 776-byte cleanup at 0x3d83020.
[probe.rs](probe.rs) uses Book of SpotMarket from the
[typed state decoder](../RE-008-fam-a-order-decoders/) and the locked
IndexMap 2.7.1 and hashbrown 0.15.2 sources. Neither the state nor
dependency source is edited. The outside-in type association comes
from the Exchange fields. Drop code alone does not distinguish market
types with identical destruction behavior.

In the lower cleanup each of the two halves at +0xa8 and +0xc8 drops
either the deque via 0x24fa0d0 or an owned tree iterator via 0x2480ed0.
The first index table begins at +0x18 and the second at +0x50. On both
ordinary and exceptional paths the second bucket vector is dropped
with one call to 0x22fe740. In the unmodified inlining control the
compiler splits this call into the vector's Drop trait invocation
and the raw buffer release, giving 1,142 bytes. Four internal branches
at +387, +397, +494 and +504 shift before the first divergent cleanup
at +562. The slab uses 0x110-byte entries and the last map uses
0x70-byte deque rows.

[advice.py](advice.py) reads local unoptimized LLVM IR symbols and
requests that the one vector destructor stay out of line through the
IndexMapCore, IndexMap, SeqMap, CloidTracker and Book call chain.
The five entries use the
[LLVM 22 replay advisor format](https://raw.githubusercontent.com/llvm/llvm-project/release/22.x/llvm/lib/Analysis/ReplayInlineAdvisor.cpp).
This is a synthetic compiler policy for a matching experiment. There
is no claim the node used an inline profile. It supplies no bytes,
addresses or instruction edits. Advice at only the outermost frame
gave the same wrong 1,142-byte extent. The probe retains the price
level iterator and deque specializations by taking function addresses.

## Results

The unplaced [object](bodies.bin) matches two of nine same-size text
FDEs outside the 35 compiler fields. Both 195-byte vector owners call at
+48 and +144. The full relative CFI programs agree allowing trailing
zero padding, as do the 100-byte LSDAs and the CIE outside the personality
field. [records.json](records.json) includes all differing offsets,
compiler relocations, negative controls, placements and destination hashes.

| Target, exclusive end | Vector owner | Raw equal | Outside fields | After placement |
|---|---|---:|---:|---:|
| 0x22fb890..0x22fbcc6 | 0x187b310 | 956/1,078 | 938/938 | 1,078/1,078 |
| 0x2315540..0x2315976 | 0x187ee50 | 949/1,078 | 938/938 | 1,078/1,078 |

The empirical placement rule uses the two
[837-byte drops](../RE-001-node115-book-outer-drops/) in address order.
Their paired helpers supply the level and iterator calls. Their user
map arms supply the tree and deque destinations. The Location records
at 0x64459b0 and 0x6445938 agree on the hashbrown path suffix and
coordinates 2489:9 and 169:43. The compiled path prefix depends on
the checkout, and filename equality remains open. Three GOT slots
are checked against their dynamic relocations and the PLT target
against the named _Unwind_Resume import.

The nearest 208-byte and 102-byte helpers with the same direct
destinations place the two unwind drops. For the three shared
helpers the closest whole-symbol match to the pair's midpoint
places fields +966, +1033 and +1045. The selected 147-byte
CloidTracker itself calls the missing vector helper at +128.
These choices were developed after inspecting both target bodies.
Replay uses no measured call displacements from the two 1,078-byte
bodies when assigning the fields. It still depends on target-derived
addresses, layouts and compiler choices. This is a retrospective
placement check and leaves independent build recovery open.

For each site all 938 one-bit nonfield changes, 35 missing fields,
35 misdirected operands, 74 alternate helper choices and the reversed
837-byte family assignment reject. Five of ten distinct direct internal
child symbols match outside their fields. The two level, two user map
and bucket vector callees have different extents. Full visitor, child
graph, data, personality and whole-image equivalence remain open.

## Offline replay

Requires Rust 1.95.0, GNU c++filt, Python 3, Capstone 5.0.7 and
llvm-dis capable of reading LLVM 22 bitcode. The tested reader was
23.1.5. Two independent directories gave identical records and
[logs](offline.log). No captured executable or probe runs.

```sh
p=research/work-items/RE-002-node115-serde-exchange-book-drop
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" work/book-drop-a
python3 -B "$p/rebuild.py" work/book-drop-a
bash "$p/build.sh" work/book-drop-b
python3 -B "$p/rebuild.py" work/book-drop-b
```
