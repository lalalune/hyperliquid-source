# RE-006 #3915: stored order to frontend row, 0x58e9e20 (spot) and 0x58ea8d0 (perp) (matched)

Orderbook. Static Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. ELF VAs, exclusive ends.
Both complete FDE extents are reproduced: 2,729 bytes each, 0 bytes differ outside 24 relocation fields, and the placed
bodies equal the target. CIE and the 76-byte LSDA are equal too. This replaces the 2,745-byte extent-mismatch candidates
under the same window ids. [harness/](harness/) is the superseded cargo source of those candidates; nothing here uses it.

    p=research/work-items/RE-006-node115-orderbook-p03-order-row-58e9e20
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    python3 "$p/observe.py"
    python3 "$p/record.py" --out "$TMPDIR/rr"
    python3 -m unittest tests.test_orderbook_p03_order_row_58e9e20_115

[offline.log](offline.log) holds the raw output. No captured code is run; the only built code that runs is the source's
own tests.

## Observations (from #115, [observe.py](observe.py))

* The two functions have 524 equal instructions; only three direct callees differ: slab row builder
  0x58eb380 / 0x58eb9d0, trigger row builder 0x58ecac0 / 0x58ed0f0, child collector 0x5b304d0 / 0x5b30830.
  Shared: drops 0x5957f70, 0x5b1e430, 0x5953470 (the last two are the same row drop, emitted twice; the build does so too).
* Arguments: rdi output row (168 bytes), rsi the book, rdx an owned entry read at +0x00..+0xc8. Entry byte +0x19 selects
  the path: 2 builds a 0x110-byte record for the slab builder, any other value a 0xc8-byte record for the trigger builder.
* The 12 bytes at entry +0xa8 go through chrono's day arithmetic to milliseconds, clamped at zero, in both paths.
* The optional block at entry +0x60 is cloned into each record with capacity = length. The clone is freed after the
  builder returns, the original at the end.
* The slab record carries the lots at +0x00 as given, and as value-or-zero in two size slots; kind 1 when entry byte
  +0x10 is 3, else 0. The trigger record computes its kind as (2 * byte +0x19 + 3) xor byte +0x18.
* The 72-byte elements at entry +0x48 go to the collector with six captured words; the result replaces the row vector
  at +0x30, whose old elements are dropped first.

## Source

[convert.rs](convert.rs) has one generic `convert<V: Venue>` for both instances, [types.rs](types.rs) the layout
projections as an upstream crate, [time.rs](time.rs) the date type with chrono 0.4.38's arithmetic (MIT OR Apache-2.0).

What the match depends on, and what supports it:

| Property | Support |
|---|---|
| The slab record is declared `head, untriggered, sz, orig, priority, user, tif, terms, id` | Fields are stored in declaration order; rustc's own layout of this declaration gives the observed offsets |
| `convert` is only called directly inside its module | #115 does not return the output pointer in rax: LLVM drops `sret` only for such functions |
| The child iterator is a named local | It has its own stack slot, shared with nothing; the temporary form is a negative control |
| The clone of the optional block is compiled in the upstream crate, in another unit than `RawVec` | The capacity check stays `shr 0x3b` + compare instead of being folded |
| Terms drop stays out of line, record drops are inlined around it | Both cleanup pads call 0x5957f70, one with record + 0x20 |
| The trigger arm comes first | It takes the lower of two equal 20-byte slots |

Build devices, not claims about the original source: 2 codegen units for both crates; the eight `fill_i*` functions,
which only steer which generic functions share a unit with `convert` (without them: 2,761 bytes); the unused by-value
copy in `Venue::read`, which makes rustc treat the local time as reused (without it one 12-byte copy is emitted in the
other order); the three `drop_terms_*` functions and the two `seed_*` callers. All names are inferred.

## Comparison scope

Callees are opaque never-inlined stubs; their bodies are not compared here. record.py checks that each destination is an
FDE start or a GOT slot with the expected symbol or function, and that the fields of #115 lead there. Which stub stands
for which callee follows from position and argument registers.

Negative controls: one codegen unit, the iterator as a temporary, the slab record declared in layout order (2,729 bytes
each, different bodies), and no unit steering (2,761 bytes).

Unknown: the real types and names, whether entry +0x28 is used, and the closure body behind the collector.
