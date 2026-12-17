# RE-002 · Collection cleanup layouts in Linux x86-64 node #115

SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [Rust probe](harness/src/main.rs) exercises the Rust 1.95 standard
library with a jemalloc global allocator. No captured program is executed.
[Two independent builds](offline.log) give seven identical object files
each. [Raw object bodies](bodies.bin) agree on 3,464 of 3,966 target bytes
in 28 complete .text FDEs. All 3,434 bytes outside the 133 four-byte
relocation fields agree. **No complete raw matches.** The [comparisons](records.json)
include all reference destinations and both raw and unmasked differences.

## Evidence

The 94-byte allocation cleanups alone cannot distinguish a Vec from a
VecDeque. All five 160-byte-stride outer functions share the same object
bytes. Their three typed compiler symbols point to different loops. The
target selects each loop by the call at +7.

| Outer site | Callee | Observed loop |
| --- | --- | --- |
| 0x24297a0, 0x2775ca0, 0x2dd9f30 | 0x2325030 | 199 bytes, length at +16, tagged tail at +80 |
| 0x2ddeb00 | 0x24fe800 | 533 bytes, head at +16 and length at +24, two slices |
| 0x3016040 | 0x3da54c0 | 123 bytes, length at +16, capacities at 0, 32, 64, 88 |

The 160-byte Pair layout has two 24-byte byte vectors at +32 and +56.
The probe models the tail as an enum with a vector of 40-byte elements
and a second variant whose first field has an opaque destructor. Equal
storage for the two variants allows the compiler to use the capacity
niche. Putting the larger payload first in memory moved the member away
from +88 and failed the loop comparison. The explicit C layout fixes the
offset. Neither the field names nor the payload's real type is known.

The deque loop repeats the call to 0x246e590 and shares a 96-byte cleanup
at 0x24b6660 with the 183-byte second-slice guard at 0x24af340. Both
helpers agree outside fields. The Vec loop instead calls 0x2312b50 on
unwind. Its 96-byte helper fails at 31 non-relocation bytes. The failed
body and comparison are retained, and that routine stays outside the
new set. The member destructor itself remains unresolved.

Six other allocation cleanups scale by 192 and call 0x24f9b00. Its head,
length and stride agree with a VecDeque. The harness tests the outer
allocation layout only. The existing comparison at 0x24f9b00 is unchanged.
Three additional two-slice loops use 80, 104 and 112-byte elements.
The probe follows the relocation from a typed outer symbol to each
inner compiler method. Target parent calls, repeated member calls and
unwind calls constrain nine slice cleanup sites. The owning generic
cannot be recovered from a short cleanup loop alone.

The [previous census](../RE-002-i3929-harness-same-extent-census/)
supplies 23 original comparisons. Replaying those bodies and preserving
the original masks shows a gain of 96 raw bytes. Five callees are new.
The five 160-byte-stride outer comparisons are retained here only.
Their compiler bytes also agree with the
[Alloy and Serde peer](../RE-002-node115-deps-wave-alloy-serde/) at
indices 141, 172, 196, 197 and 213. The original census checks both
sides of those comparisons by hash. The registry retains its previous
entries there. The other 18 upgrades and five new callees cover 3,496
bytes. Six other apparent matches have different destination vectors and stay
out of this change. They are included as controls, without a conclusion
about deeper equivalence. Target addresses never enter the object bytes.
Neither unwind data equality nor original package or link identity is
claimed.

## Offline replay

Use the locked source dependencies, Python 3 with Capstone and pyelftools,
and the rustc and Cargo versions in the log. Run from the repository root.

```sh
p=research/work-items/RE-002-node115-collection-drop-layouts
scratch=$(mktemp -d)
python3 -B "$p/compare.py" "$scratch/a" --build
python3 -B "$p/compare.py" "$scratch/b" --build
(cd "$p" && sha256sum --check MANIFEST.sha256)
```

The [replay](compare.py) verifies target, census, exact FDE extents,
function symbols, object field offsets, addends and decoded references.
It rejects 270 literal corruptions at edge positions and all 133 omitted
fields. Each replay checks both output files byte for byte.
