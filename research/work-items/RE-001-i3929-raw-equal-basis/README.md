# RE-001 · What the node #115 raw-equal total rests on (#3929)

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Snapshot: `5e393b6b3a` plus the component FDE twin change of 2026-12-17. This packet changes no registry row and no gate.

## Question

The progress tables report raw-equal bytes and raw-equal windows. Many rows were first compared as unlinked compiler output with
relocation fields masked, and later packets filled those fields in. How much of the total did the compiler emit, and how much is
reference operands placed afterwards?

## Result

Share of 83,719,936 `.text` bytes:

| Measure | All | First-party | Dependency |
| --- | ---: | ---: | ---: |
| Compared | 40,103,746 (47.902%) | 6,466,324 (7.724%) | 33,637,422 (40.179%) |
| Raw-equal, as reported | 39,110,556 (46.716%) | 6,124,429 (7.315%) | 32,986,127 (39.401%) |
| Raw-equal before placement | 37,115,168 (44.333%) | 5,976,523 (7.139%) | 31,138,645 (37.194%) |
| Equal bytes outside relocation fields | 36,854,398 (44.021%) | 5,946,789 (7.103%) | 30,907,609 (36.918%) |
| Raw-equal windows, as reported | 68,233 of 97,258 | 3,931 of 11,839 | 64,302 of 85,419 |
| Raw-equal windows before placement | 8,443 | 742 | 7,701 |

Placement adds 1,995,388 raw-equal bytes, about 2.4% of `.text`. Its effect on window counts is much larger: 59,790 of the 68,233
raw-equal windows became raw-equal through placement. Read the raw-equal window count as "compiled body and placed references match",
not as "the compiler produced these bytes".

The figures before placement are upper bounds. A row registered with its references already filled in has no archived earlier body and
counts here as compiler output. 142 rows whose archived body had another extent or other code bytes also count with their present values.

## One compiled body credited at several addresses

A compiled function names fixed callees and data. 62,957 windows share their compiled body with at least one other window. For each body
the script resolves every relocation field in the target and takes the most common destination vector as that body's own.

| Measure | All | First-party | Dependency |
| --- | ---: | ---: | ---: |
| Windows with other destinations than the body's own | 50,796 (16,597,097 B) | 2,903 (2,083,250 B) | 47,893 (14,513,847 B) |
| of these, at least one site reaches an FDE of another length | 8,021 (4,769,167 B) | 947 (996,834 B) | 7,074 (3,772,333 B) |

The first row includes harmless cases, such as copies of one callee or one literal in several codegen units. The second row does not: an
FDE of another length is another function. It is a lower bound, because equal lengths prove nothing and differing strings are not counted.
In those 947 first-party windows (15.4% of first-party compared bytes) the code shape is matched, but the registered source calls something else.
Rule (h) was applied to the upper-half and component twin packets only. `basis.json` lists the remaining first-party rows by packet;
the largest are RE-008-alt-vote-trackers (87 windows, 232,619 B), RE-001-i3906-foundation-relocations-wave3 (155, 220,654 B),
RE-010-alt-action-serializers (173, 116,891 B) and RE-002-node115-elf-json-small-map (101, 112,371 B).

## Where placed operands can come from

This packet does not grade the placement packets. One was read: [foundation relocations wave 3](../RE-001-i3906-foundation-relocations-wave3/evidence.md)
(1,117 windows) takes each destination from sibling functions with the same masked body in the captured binary. Its prediction step does not
read the window being scored, but the fields to place and the fields to leave open are fixed in `specs.json`. Such a match shows that the
siblings use the same callees. It does not show that the source names them.

## Method and controls

`basis.py` walks `prior_candidate` from every offset-aligned row to its oldest archived body, checks that body's digest and repeats
`byte_progress.compare` with the relocation list archived with it. It recomputes the digest of every target window. For 500 placed rows it
also flips one byte outside the relocation fields and requires the replay to reject it. Raw run: `offline.log`.

```sh
make fde-index
python3 research/work-items/RE-001-i3929-raw-equal-basis/basis.py          # live registry
python3 research/work-items/RE-001-i3929-raw-equal-basis/basis.py --write  # refresh basis.json
```

## Open

- Grade the placement packets by evidence source: data contents, imports and symbols, sibling functions in the target, or whole-body fit.
- Bind or retire the 947 first-party windows. Their owners have to decide, because some may have a compiled body of their own.
- `identity` stays false for all 23 components. `total_function_windows` is not measured here.
