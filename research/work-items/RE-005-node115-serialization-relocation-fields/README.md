RE-005 · Relocation fields of 80 serialization codec windows, filled from node 115
=================================================================================

- Component: `serialization` (#3907, audit #3929). Identity gate stays false.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Read as data, never run.

Result
------

The codec-closure inventory has 89 serialization windows that equal #115 everywhere except their relocation
fields. [place.py](place.py) takes 84 of them (the other 5 are copy-pipeline entries in
`exact-copies*.json`, left to that pipeline) and fills each relocation field with the bytes #115 has there.

| | Windows | Bytes | Fields |
| --- | ---: | ---: | ---: |
| Placed, now raw-equal | 80 | 64,678 | 930 |
| Not placed (prediction refuted, see below) | 4 | 2,542 | 20 |

**Method, stated plainly:** the field values come from the target. This is the "placed operands" method the
project owner accepted on 2026-12-17; it is not a link of our own objects. No code byte outside a recorded
relocation field is changed, and no window extent or owner changes.

What is checked
---------------

Each destination is decoded from the #115 field (S = P + value - addend) and must have the kind the
relocation record says:

| Destination kind (placed windows) | Fields |
| --- | ---: |
| call (PLT32) to an `.eh_frame` function start | 539 |
| call (PLT32) into `.plt` | 39 |
| GOTPCREL(X) load from a `.got` slot | 180 |
| PC32 to an `.eh_frame` function start | 23 |
| PC32 into `.rodata` | 123 |
| PC32 into `.data.rel.ro` | 26 |

No field fails its kind check. Independently of the target field, a call whose record names a symbol was
predicted where the evidence row of a registered window names the same demangled symbol (crate hashes
removed). c++filt also drops the instantiating crate of a v0 symbol (`..._4node`, `..._5model`), so a copy
of a generic monomorphised in another crate is a different function and does not count as a prediction
(RE-004-fees-tracker-drop later recorded the `model` copies 0x39094e0 and 0x3935f50 of two btree helpers
whose `node` copies, 0x2447f90 and 0x246e3a0, are what 0x2702800 calls). 24 calls in the placed windows were predicted this way and all 24 agree with #115; 906 fields
had no such prediction.

The 4 windows left out (0x2cf04a0, 0x542bfd0, 0x542c290, 0x542efe0) each have a call whose symbol names a
registered window at another address (for example 0x2cd7d90 where #115 calls 0x5821540). The two are
separate crate-local instances of the same generic, of different length (544 B and 480 B), so the name
alone does not decide the copy. They stay equal outside relocation fields until the copy is derived.

A control flips one non-field byte of the first window; the comparison rejects it.

Registry change
---------------

`--apply` points each placed window at [placed.bin](placed.bin) and [comparison.json](comparison.json), and
keeps its earlier evidence, source and relocations under `prior_candidate`. [previous.json](previous.json)
pins those earlier entries, so the packet reproduces after the change.

Reproduce
---------

```sh
python3 -B research/work-items/RE-005-node115-serialization-relocation-fields/place.py
```

It rebuilds placed.bin and comparison.json and fails if either differs. [offline.log](offline.log) has the output.

Limits
------

- The values are read from #115: this shows the relocation records are complete and their destinations have
  the right kind, not that our build links to these addresses.
- Data destinations (`.rodata`, `.data.rel.ro`) are checked by section only, not by content.
- The serialization identity gate also needs data, vtables and unwind closed and a review; none of that is
  claimed here.
