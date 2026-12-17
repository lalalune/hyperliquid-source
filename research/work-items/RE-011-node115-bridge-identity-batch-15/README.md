# RE-011 · #3917 · Bridge2 state serializer placement

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `1eed08146`. Can the 88 relocation fields left masked by
[batch 14](../RE-011-node115-bridge-identity-batch-14/) be predicted
without reading the three parent serializers?

## Method

[Verification](verify.py) recompiles the batch 14 objects, zeroes all three
parent FDEs in the search copy of `.text` and drops their frame records. Each
destination must then be the only candidate that satisfies its constraints.

| Roles | Evidence outside the parents |
| --- | --- |
| key, map, array, integer | Edges of the one 407-byte role field FDE naming r, c, b, i and a |
| lfd, ws, wv, wd, vs, vv | Name operand in the schema literal pool and call to the same key writer |
| balance, oaw, general pruned | Wrappers called by another serializer with unrelated names |
| specialized pruned | Name operand, key writer and integer writer |
| eth, dvp, dvs, pairs, dvpd | FDE length, shared writers and child call shape |
| 22 literals | Pool order in `.rodata` and two unique keys |

The 4-byte fields are S + A - P on the zero object fields. Only after that
does the script read a parent body for comparison.

## Result

| VA | Bytes | Fields | Raw equal |
| --- | ---: | ---: | ---: |
| 0x44d2370 | 1066 | 29 | 1066 |
| 0x5afb950 | 1076 | 29 | 1076 |
| 0x291e600 | 1088 | 30 | 1088 |

All 88 shifted destinations and all 3,230 single-bit flips are rejected.
Clearing the placed fields restores each compiler object.
[Records](records.json) list every destination.

## Limits

The search rules were written after batch 14 had recorded the destinations.
Withholding the parents shows that the rest of the image determines each
destination uniquely under these rules. It is not a blind discovery. FDE
lengths and instruction offsets in the rules describe #115 callees, whose
bodies are not matched here. The opaque storage types, the Cell around the
floating value and the feature split remain batch 14 modeling choices.
These windows were already counted, so covered extent does not change. No
gate change.

## Offline replay

Rust 1.95.0, opt-level 3, checked overflow, one codegen unit. No node or
probe execution.

```sh
p=research/work-items/RE-011-node115-bridge-identity-batch-15
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
make verify test catalogue-check
```
