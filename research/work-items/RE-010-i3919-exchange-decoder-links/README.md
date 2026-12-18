# RE-010 #3919 · Where do the masked operands of the exchange decoders point?

Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
Partial: 43 already registered MessagePack decoders (281,788 B) gain operands. No extent is added and no gate changes.
37 are registered to exchange. Three (`0x19fd1b0`, `0x3072f70`, `0x4b0cef0`, 10,521 B each) were moved to
dex-registry by [RE-001-node115-function-owners](../RE-001-node115-function-owners/README.md) while this packet was
prepared, and three `FeeRateMap` decoders (`0x2766800`, `0x36a54a0`, `0x54979e0`) were moved to fees in `1b62bf633d`.
Registration keeps whatever owner and label the registry holds; only the comparison fields are replaced.

## Result

Raw-equal bytes of the 43 windows go from 266,161 to 276,143 (+9,982). Six are raw-equal from end to end:
`0x2742150`, `0x2b98e20`, `0x3659a40`, `0x44490a0`, `0x59fe8f0` and `0x5ae6050`. The other 37 keep a smaller mask.

| What the operand refers to | Rule | Confirmed | Refuted |
| --- | --- | ---: | ---: |
| imported function | earlier slot packet | 869 | 0 |
| jump table | every cell equals start + compiled arm | 232 | 0 |
| merged constant | only copy between known pool entries | 72 | 0 |
| panic Location in rmp-serde | crate, file, line, column; then outside callers | 360 | 0 |
| vtable or `std::io` error constant | plain bytes and every pointer; then outside callers | 282 | 0 |
| name table | link order | 10 | 0 |
| function | outside callers | 727 | 24 |
| function | only equal copy in the image | 0 | 18 |

1,453 of the 4,047 operands got no prediction and stay masked, as do the 42 refuted ones.

## Method

The six harnesses named in [build.sh](build.sh) were rebuilt. All 43 archived bodies came out again with the same
digest. [extract.py](extract.py) describes each relocation by what the compiler says it refers to
([symbols.json](symbols.json)) and never opens the target. Where two compiled functions have the same body but refer
to different things, the operand is left open (one case).

[rebuild.py](rebuild.py) uses the rules of the [visitor link packet](../RE-007-alt-serde-visitor-links/README.md) and
its constant pools, and adds the two data rules above. Several copies of one object exist in #115. "Outside
callers" picks the copy that the nearest function on both sides uses; none of the 43 windows counts as outside.
The destinations are predictions compared with the target afterwards, not values read from it. The order of the
windows in the target is an input, because callers are chosen by address.

## Controls

The [test](../../../tests/test_exchange_decoder_links_115.py) overwrites all 4,047 operands with `0x7fffffff` and
gets the same predictions. All 2,552 placed destinations shifted by 8 bytes fail. A changed Location line and a changed
constant byte have no candidate.

## What the refuted predictions show

- 18 are one callee in the three `FundingTracker` decoders (`0x192cc40`, `0x3231af0`, `0x4b9f0b0`). Our build drops the
  `BTreeMap` with a 730-byte function equal to `0x2f0cfc0`; the node calls `0x2476150`, a 139-byte drop of a
  `BTreeMap`. The surrounding decoder matches. Why the node kept the traversal out of line is unknown.
- The other 24 chose the wrong copy among equal functions. They say nothing about types.

## Limits

196 strings have no match at all, 101 have several and 79 are shorter than four bytes. 676 callees have several equal
copies without agreeing neighbours, and 284 have no equal function outside this packet.

## Reproduce

```sh
python3 research/work-items/RE-010-i3919-exchange-decoder-links/rebuild.py
python3 tools/run_tests.py --only tests/test_exchange_decoder_links_115.py
sh research/work-items/RE-010-i3919-exchange-decoder-links/build.sh "$(mktemp -d)"   # optional: rebuilds symbols.json
```

Output is in [offline.log](offline.log).

## Next

Describe the 196 unmatched strings: they are the part of our types that differs from the node.
