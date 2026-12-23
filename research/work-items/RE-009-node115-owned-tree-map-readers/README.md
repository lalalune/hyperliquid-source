# RE-009 · Readers of maps whose tree is freed by its own Drop, node #115

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison only. Partial evidence for
#3919 (exchange), #3916 (risk) and #3906 (foundation); no gate change.

## Question

RE-002-node115-serde-family-b defines `ExchangeMisc`, `UserStates` and `MedianStreamTracker` but leaves their large
readers open: "they differ in which `BTreeMap` drops ... are inlined". Which source shape gives the node's bytes?

## Result

Two changes to that packet's harness, applied by [derive.py](derive.py), make eight open functions equal outside
their relocation fields:

1. The large side of `L1Map` is a transparent wrapper around the `BTreeMap` that frees it in its own `Drop`. Its drop
   then stays a call where the plain field's drop is inlined.
2. `DateTime::unix_millis` lives in the upstream crate, where the node also has it as its own function (0x1567990).

| Function | Bytes | Equal before linking | Relocations | Reader |
| --- | ---: | ---: | ---: | --- |
| 0x31050e0 | 11,761 | 11,037 | 189 | `ExchangeMisc`, MessagePack `any_inner` |
| 0x400cec0 | 12,681 | 11,937 | 196 | `ExchangeMisc`, JSON `deserialize_struct` |
| 0x1929ae0 | 12,631 | 11,968 | 177 | `UserStates`, MessagePack `any_inner` |
| 0x4b21510 | 12,631 | 11,969 | 177 | second copy of 0x1929ae0 |
| 0x1840820 | 2,395 | 2,202 | 52 | `UserStates` from bytes, `visit_seq` |
| 0x48184a0 | 2,395 | 2,198 | 52 | second copy of 0x1840820 |
| 0x186cbb0 | 715 | 628 | 23 | `MedianStreamTracker` from bytes, `visit_seq` |
| 0x4841730 | 715 | 625 | 23 | second copy of 0x186cbb0 |

55,924 bytes, five compiled bodies. [functions.tsv](functions.tsv) gives the component, taken from
`RE-001-node115-function-owners`: `proved` for the two `ExchangeMisc` readers, `lead` for the others.

## What is checked

Each window is one complete `.eh_frame` range and a compiled function of the same length. [census.py](census.py) uses
the comparison of RE-002-node115-serde-family-b: every byte outside a relocation field is equal, calls land on
function starts, constants and strings are equal, and jump tables send each index to the same offset. The names of
called helpers are not proved.

Controls ([offline.log](offline.log)): the unchanged harness gives none of the eight functions; change 1 alone gives
six (31,482 bytes, without the two `ExchangeMisc` readers); change 2 alone gives none. A flipped byte outside the
fields is refused in each window. Two separate builds give the same bodies.

## Limits

* The wrapper is an inference from which drops are calls. Another type with an out-of-line drop would look the same;
  the wrapper's name and the node's own source are not known.
* `l1_map` and the clock crate are one crate each in this harness; the node's crate borders are not proved.
* The same builds also reproduce 0x18040a0, 0x2f970d0. Other work held those addresses when this packet was
  registered, so they are not claimed here.
* Relocation fields are not filled, so this is not a link or whole-node result.

## Replay

    p=research/work-items/RE-009-node115-owned-tree-map-readers
    JOBS=5 bash $p/build.sh OUT                              # offline, vendored crates, about 5 minutes
    python3 -B $p/census.py --verify OUT/rmp,OUT/second
    python3 -B $p/census.py --verify                         # saved bodies only
    (cd $p && sha256sum -c MANIFEST.sha256)

The final link of the harness may fail, because one harness only declares its allocator symbols; the compared objects
exist before that step.
