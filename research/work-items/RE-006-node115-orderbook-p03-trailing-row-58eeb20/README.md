# RE-006 orderbook-p03: spot mapped/trailing row builder 0x58eeb20 (partial, same extent)

Target: Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. ELF VAs, exclusive ends.

## What this packet adds

[RE-006-i3915-trailing-price](../RE-006-i3915-trailing-price/) (another fleet, MIT) recovered a source for the row
builder 0x58eeb20..0x58ef281 (1,889 B, FDE-bounded) that reproduces its extent, and compared it without registering a
window. This packet copies its `mapped.rs` byte for byte, rebuilds it with the same flags, reads the post-LTO
STT_FUNC `mapped` and registers it as window `node115-fp-orderbook-p03-trailing-row-58eeb20`, labelled
`unmatched same-extent candidate` (component orderbook). The analysis of the function (tag 2 forwards to the trigger
row 0x58ecac0, trailing price adjustment, round through GOT 0x64e1890, condition text 0x5a20e80) is that packet's.

## Observations ([offline.log](offline.log))

* Target 1,889 B, frame 0xd8; build 1,889 B, frame 0xd8; two runs give the same body (SHA-256 4453965e...).
* 1,459 of 1,889 bytes equal raw (relocated fields are left as the compiler wrote them, so they count as differences);
  367 of 387 instructions equal with registers masked, 366 with operands exact (the build has 388 instructions).
* RE-006-i3915-trailing-price places all 58 relocated fields from #115 and reports 1,655/1,889 equal; the remaining
  differences are two cold blocks (token unwrap, saturation) in reverse order at 0x58ef1b9..0x58ef1d2 and the
  publication sequence at 0x58ef0a8 (the build advances r14 by 0xa1, #115 uses explicit displacements). This packet
  does not repeat the placement; it registers the raw compiled body.

## Inference and unknowns

The callers (0x5944849 child lookup) and data are orderbook frontend rows, so the window is attributed to orderbook,
although owners.tsv leads it to assets from inlined l1/spot_meta.rs panic locations. Unknown: the inlining context
that puts the two cold blocks in #115 order, the private source types, unwind beyond the source packet's check.

## Reproduce

```sh
d=research/work-items/RE-006-node115-orderbook-p03-trailing-row-58eeb20
(cd $d && sha256sum -c MANIFEST.sha256)
python3 $d/record.py --out "$TMPDIR/tw"
python3 tools/run_tests.py --only tests/test_orderbook_p03_trailing_row_58eeb20_115.py
```
