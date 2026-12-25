# RE-007 #3916 · part-risk-34 · books pair to counter on #115

Linux x86-64 artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base f7af0efa5b74dcab057d07570eaa72276c5af13e plus this change.
Static analysis only. Component risk with an orderbook caller.

## Question and change

Can both lanes of the registered books reader use the real counter and retain
the observed success/error ABI? RE-006-node115-orderbook-fde-rebuild used
ob_stubs::convert. RE-006-i3915-books-order-eval-and-pair-wave2 used
book_px_helper. Neither linked that call to this implementation.
In src/node115-risk-book-counter, src/lib.rs exposes the existing main.rs
definitions and src/pair.rs implements the reader against Book and Ctx.
The existing other/raw functions retain out-of-line lookup code. The locked
local dependencies remain indexmap 2.10.0, hashbrown 0.15.4 and equivalent
1.0.2 from node115-risk-spot-hold-release/vendor. No manifest change.

tests/pair.rs checks layout, both bypass directions without a slot, repeated
indices, 100000000 and its neighbors, distinct simultaneous errors, and a
second out-of-range bypass after a first error. The four existing target_vectors
tests check layouts, counter paths and two panic boundaries.

## Observations

The verified 285-byte FDE [0x46deb90,0x46decad) reads 288-byte entries at
+0x108. Both bounds branches precede the respective index comparisons.
The two bounds paths reference books.rs 14:16. Calls at 0x46debf0 and
0x46dec48 use the same GOT slot independently recovered from the spot-route
call at 0x3d19d23. Its R_X86_64_RELATIVE addend is 0x3c06980.
Both compiler GOTPCREL references name the exact symbol defined by the
rebuilt counter object. No operand replacement or placement mask beyond
actual compiler RELA fields. The first call tests the returned second word
and sets dil on zero, then proceeds to lane two even for an error. Lane two
sets al similarly. Stores at 0x46dec63 onward give tag, low byte and word
at +0,+1,+8 and again 16 bytes later. The extra byte is meaningful on
error only. The bypass skips conversion after fetching the entry.

The counter's two direct get_index_of calls select different compiled
sections. Following those relocations matches both complete target extents.
The verifier checks actual PC-relative FDE starts and lengths, CIE markers,
full linear decode and internal branch boundaries for the four comparisons.
offline.log records compiler hex, ELF relocation types (2 PC32, 4 PLT32,
9 GOTPCREL), addends, target instructions and destinations. Flipping bit
zero of the actual RELATIVE record's addend is rejected. Swapping lookup
sections fails in both directions before their first relocation.

| Start | Length | Raw equal | RELA bytes | Other differences |
| --- | ---: | ---: | ---: | ---: |
| 0x46deb90 | 285 | 261 | 24 | 0 |
| 0x3c06980 | 454 | 418 | 40 | 0 |
| 0x3ed2180 | 244 | 212 | 32 | 0 |
| 0x3ed2280 | 244 | 212 | 32 | 0 |

## Interpretation and limits

Native index, NonZeroU64 input and domain names are inferred. A nonzero
input invariant is unproved for the bypass. Successful conversion retains
room and discards px. The spot_meta.rs locations and books caller support
a shared interface. Unique risk ownership remains open. The catalogue
already registers all four windows (261, 430, 244, 244 raw equal respectively).
Our unlinked objects retain all compiler fields. No new window credit.
Coordinator candidate for edge evidence only: both orderbook calls to the
risk counter and the two distinct lookup edges. No gate change.

The linked hash helper in this build is 355 bytes versus 371 at 0x47172c0,
277 differences over the common length. Its relocation is logged. Earlier
foundation matches from other builds do not close this discrepancy.
Panic helper identity, source Location data equality, unwind equivalence,
whole executable layout and higher-level behavior remain open.

## Replay from root

```sh
p=research/work-items/RE-007-node115-part-risk-34-proof
make doctor
make verify
python3 "$p/verify.py" > work/r34repeat
cmp work/r34repeat "$p/offline.log"
CARGO_BUILD_JOBS=2 python3 research/work-items/RE-007-node115-risk-book-counter/verify.py --rebuild
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

build.sh runs the release Cargo tests offline with two jobs and compiles
the same sources separately with rustc +1.95.0 for cross-unit relocation
inspection. The scratch reader root reexports the producer definitions.
This is a comparison configuration. The original node CGU graph is unknown.
Two verifier logs agreed locally. The old verifier reported an identical
rebuild. make doctor passed. make verify passed import checks then failed
on the unrelated RE-001-node115-lu-bintableinit-caller-6sites manifest
for tools/node115_lu_bintableinit_caller_6sites.py (expected bfb3bc89,
checkout b2a27354). Neither file changed here.
