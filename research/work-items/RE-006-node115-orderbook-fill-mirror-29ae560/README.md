# RE-006 #3915: a spot fill seen from the paired book, 0x29ae560 (matched)

Orderbook. Static Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. ELF VAs, exclusive ends.
The complete FDE 0x29ae560..0x29ae8b6 is reproduced: 854 bytes, 0 bytes differ outside 8 relocation fields, and the placed
body equals the target. CIE and the 32-byte LSDA are equal too. The window was unmatched before.

    p=research/work-items/RE-006-node115-orderbook-fill-mirror-29ae560
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    python3 "$p/record.py" --out "$TMPDIR/fm"
    python3 -m unittest tests.test_orderbook_fill_mirror_29ae560_115

[offline.log](offline.log) holds the raw output. Nothing built or captured is run.

## Observations (from #115)

* Arguments: rdi result (0x2b8 bytes, u64 2 at +0 means none), rsi a 0x2b8-byte fill, rdx passed on unchanged, rcx a
  context. Only caller: 0x22f2349 in 0x22f22a0, which replaces the fill in place when a result comes back.
* The value at fill +0x288 is optional (0 = absent). If present, 0x3c06980 gets (context +0xd8, index at fill +0x250,
  value, context +0x90); a zero word at result +8 ends the function with none. Otherwise that word is the new value.
* The first 0x288 bytes are cloned (two 0x128-byte halves through 0x296cfa0) and go to 0x3d19aa0 with context +0x90 and
  the passed-on argument. A result tag above 1 gives none.
* In the result, the words at +0x250 and +0x258 are exchanged against 0x3d19aa0's output (`pshufd 0x4e`), the byte at
  +0x292 is inverted, and +0x290, +0x291 and the 33 bytes at +0x293 are copied from the input.

## Inference

0x3d19aa0 is matched in [RE-004-spot-route-115](../RE-004-spot-route-115/README.md): it returns
`Result<Option<_>, u8>` (tag 3 error, tag 2 none) and takes index +0x250, price +0x258 but returns price +0x250, index
+0x258. So the exchange is a conversion between two structs with a different field order, not a change of meaning.
The function restates a fill of one spot book as a fill of the paired book: paired price, paired index, other side.

## Source

[types.rs](types.rs) has the layout projections and stubs of the two callees as an upstream crate (#115 calls both
through the GOT), [fill.rs](fill.rs) the function. What the match depends on:

| Property | Support |
|---|---|
| The last step is a closure that returns early | The address of the 33-byte value is taken before the call and used after it; without the closure: 857 bytes |
| The two failing results are match arms | Tag test `cmp 1; ja`. `let .. else` gives the same length and `cmp 2; jae` |
| Declaration order `id, halves, index, price, size, zero, flag` (`Row`), `id, flag, halves, price, index, ..` (`Paired`) | Fields are stored in declaration order |

Build devices, not claims about the original source: 16 codegen units (4 give the same body), `copies` as a second user of
the row clone, `seed`. All names, the split of the 33 bytes into 1 + 32 and the meaning of +0x290 and +0x291 are inferred or
unknown. The element types are the stand-ins of RE-002-node115-p07-half-row-map-fold.

## Comparison scope

Callees are not compared here; the two stubs only carry a signature. record.py checks that each destination is an FDE start,
the unwind symbol or a GOT slot that resolves to the expected function or symbol, and that the fields of #115 lead there.

Negative controls (all rejected): one codegen unit (550 bytes), `let .. else` (854), no closure (857), one field order for
both structs (845), side not inverted (851); every byte outside the fields flipped, every destination shifted by one.
