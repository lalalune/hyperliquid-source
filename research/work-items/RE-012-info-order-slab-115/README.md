# RE-012 #3921 · Resting and trigger order rendering for both markets

Component orderbook since 2026-12-19, first registered as info-api. These functions are shared order-book code that the openOrders
collectors call; see ../RE-015-node115-info-api-order-render-owners/. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF virtual addresses with exclusive ends. Source base ab47b2846f.
Partial identity comparisons only. No gate change.

## Evidence

The [child callbacks](../RE-012-info-child-orders-115/) call 0x23db9b0
at 0x2427b93 and 0x23dbe90 at 0x24277c3. These are also the slab
paths from the [per-market collectors](../RE-012-info-order-markets-115/).
Each takes the book in RSI, slot in RDX and metadata in RCX.
It returns a 168-byte row and another word at +0xa8. The projection
models that word as optional priority, consistent with the 0xd8
slot load and the copies in the child callbacks excluding it.
Field names and hidden state remain inferences.

| Path | Market calls | Child collection | Kind name | Children stored | Extra word |
|---|---|---|---|---|---|
| Perpetual | 0x23672fb, 0x23677de | 0x23dbc53 → 0x234e5f0 | 0x23dbc67 | 0x23dbcec | 0x23dbdc5 |
| Spot | 0x236299b, 0x2362e5e | 0x23dc1ff → 0x236a2e0 | 0x23dc216 | 0x23dc2b7 | 0x23dc38d |

The 20-byte address copied from slot +0xf8, IDs at +0x58/+0x60
and the book and metadata references supply each nested collection.
The kind call through 0x64e5a58 → 0x4497070 is separate from
the choice between N/A (low dword below two) and Triggered.
The comparison covers the output stores and cleanup paths.
It does not establish all consumers of the trailing word.

### Scale selection

Perpetual takes the book word at +0x110. Its quotient by 10,000
must equal the metadata word at +0x50. The remainder must index a
32-byte element. At 0x23dbb12 a scale of seven or higher takes
the checked subtraction failure. Six gives a price divisor of one.
Spot calls through 0x64e5a60 → 0x3c087b0 during symbol construction.
It uses a pair of token indices and 344-byte records. At 0x23dc0dd
the quote byte at +73 below the base byte at +72 causes failure.
Equality gives a price divisor of one. Size uses the base exponent.
Zero current or original size bypasses its division.

| Scale load | Perpetual | Spot | Address |
|---|---|---|---|
| Price | 0x23dbb2b | 0x23dc0ea | 0x5ed748 |
| Current size | 0x23dbb58 | 0x23dc117 | 0x60d448 |
| Original size | 0x23dbc9f | 0x23dc26a | 0x60d448 |

The two arrays agree in all 2,048 bytes, SHA-256
`c52e69e38a80111925c9dceceeb51ea0820b66a8619b1dc946a63449dbd70e09`.
[build.sh](build.sh) reuses the MIT [perpetual](../RE-006-i3915-perp-rows/)
and [spot](../RE-006-i3915-slab-row/) projections. In the controls the
compiler shares the scale reference across price and current size.
Retaining two Rust statics with `#[used]`, both computed from the
same multiplication loop, emits the additional seven-byte LEA and
reproduces both functions. This is a sufficient compilation context.
The original Rust declarations and reason for duplication are unknown.

### Trigger orders

The perpetual path enters 0x23de9f0 from 0x236723b, 0x2367583
and the child callback at 0x2427b36. Spot enters 0x23e02c0 from
0x236290b, 0x2362c1a and 0x2427795. The compare with two at
0x23e02dd selects the pointer adjustment by eight and the call at
0x23e02f0 to 0x23de360. The other branch remains open. The two
renderers call their respective child collectors at 0x23ded4f
and 0x23de78f. The full .text E8 searches yield seven calls to
each resting renderer and to the perpetual trigger renderer, two
to the spot trigger renderer and no RELATIVE pointers to these roots.

The Rust projection interprets the word at +0xb8 as a trigger price
and combines +0xc1 with side at +0xb2 by XOR to choose "above"
or "below". The string at 0x43697b supplies the format template.
The absent lots case sets the position flag and zero size. The row
uses the same size for current and original amounts here. Tests
cover the field layout, symbol and scale boundaries and rendering.

Starting from the MIT [perpetual](../RE-006-i3915-perp-rows/)
and [spot](../RE-006-i3915-trigger-row/) trigger projections,
both builds use the [amount formatter](../RE-006-i3915-trailing-text/)
and two scale statics. Destructuring a copy of the trigger with the
other order fields reproduces the perpetual target. Borrowing the
field later produces 1,389 bytes. For spot we also inline the text
builder and use the same price conversion for text and row. Passing
the symbol key directly to name allows stack reuse (0xf8-byte frame).
Naming it in the enclosing scope gives a 0x108-byte frame and six
extra bytes. These are sufficient source variants, not a recovery
of the original syntax.

## Implementation and comparison

| FDE extent | Control build | Selected build raw | RELAs | Placed | Masked candidates |
|---|---:|---:|---:|---:|---:|
| 0x23db9b0..0x23dbe85 | 1,230 | 1,134/1,237 | 26 | 1,237 | 1/7 |
| 0x23dbe90..0x23dc4db | 1,604 | 1,452/1,611 | 40 | 1,611 | 1/8 |
| 0x23de9f0..0x23def69 | 1,389 | 1,275/1,401 | 32 | 1,401 | 1/10 |
| 0x23de360..0x23de9e7 | 1,677 | 1,485/1,671 | 47 | 1,671 | 1/4 |

Zero raw-equal functions and four relocation-qualified functions.
[bodies.bin](bodies.bin) holds the unplaced STT_FUNC bytes from
rustc 1.95.0. [census.json](census.json) includes all four unequal
controls, field roles and offsets, all observed E8 callers, source
and target hashes and exception records. [census.py](census.py)
checks all instruction operands against the destination plan.
Only the four bytes of each PC32, GOTPCREL or PLT32 relocation are
masked in the single-start FDE search. Placement is S+A−P with
A = −4 except +4 for the ninth byte of PURR/USDC. No residual
mask. All 5,340 non-field byte mutations and 145 placement changes
fail, including swapping equal-content scale destinations.

All four use CIE 0x103d604. The resting order object FDEs have four extra trailing
zero CFI bytes and different length words. All other bytes agree
after reference placement with the 84-byte records at 0x1107a34
and 0x1107a88. The 52- and 68-byte exception tables match exactly
at 0x218794 and 0x2187c8, with seven and ten sites. Both placed trigger FDEs
agree in all 84 bytes at 0x1107c2c and 0x1107bd8. The 76- and
88-byte exception tables agree at 0x218960 and 0x218908, with
11 and 13 sites. The verifier
checks literal bytes, GOT bindings, the resume stub and original
panic Locations. The probe panic paths and line numbers differ
and are recorded separately. No vtable dispatch appears in the
four roots. Indirect callers remain open.

The six-byte child wrappers and 92-byte local vector drops differ
from the 523-byte collectors and 194-byte drop at 0x24391c0.
The collectors have separate evidence. Both trigger builds also
place a 19-byte Display adapter at 0x24a7c50, including its tail
jump through 0x64df720. This adapter is shared and unregistered here. The drops, renderer callees
and shared helpers receive no new credit. A consistent single link,
the complete order type and component closure remain open. Next
isolate the other branch of the spot converter at 0x23e02c0.

## Reproduce

Run at the repository root on Linux x86-64 with Capstone, pyelftools
and rustc 1.95.0. Use fresh work directories. [offline.log](offline.log)
records two builds, the rendering, layout and boundary tests and both
replays. Only independently compiled tests run. The target is read
statically.

```sh
set -eu
p=research/work-items/RE-012-info-order-slab-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
make fde-index
for d in work/i88/G work/i88/H; do
    bash "$p/build.sh" "$d"
    python3 -B "$p/census.py" "$d"
done
```
