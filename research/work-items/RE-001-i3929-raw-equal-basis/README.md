# RE-001 · What the node #115 raw-equal total rests on (#3929)

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Snapshot: `efdf5df6dd`, 2026-12-17. This packet changes no registry row and no gate.

## Correction (2026-12-17)

The first version of this packet (44d93946c5) said that at least 947 first-party windows (996,834 B) credit a body that calls a different
function, because a call site reaches an FDE of another length. That inference was wrong. ThinLTO can compile one function differently in two
codegen units, so another length does not show another source function. The test is now whether the window reads another constant, which gives
469 first-party windows (21,395 B). The placement figures were not affected.

## Question

The progress tables report raw-equal bytes and raw-equal windows. Many rows were first compared as unlinked compiler output with
relocation fields masked, and later packets filled those fields in. How much of the total did the compiler emit, and how much is
reference operands placed afterwards?

## Result

Share of 83,719,936 `.text` bytes:

| Measure | All | First-party | Dependency |
| --- | ---: | ---: | ---: |
| Compared | 41,308,991 (49.342%) | 7,578,731 (9.052%) | 33,730,260 (40.289%) |
| Raw-equal, as reported | 40,221,006 (48.042%) | 7,152,858 (8.544%) | 33,068,148 (39.499%) |
| Raw-equal before placement | 38,225,618 (45.659%) | 7,004,952 (8.367%) | 31,220,666 (37.292%) |
| Equal bytes outside relocation fields | 37,960,273 (45.342%) | 6,971,423 (8.327%) | 30,988,850 (37.015%) |
| Raw-equal windows, as reported | 68,249 of 98,321 | 3,947 of 12,555 | 64,302 of 85,766 |
| Raw-equal windows before placement | 8,459 | 758 | 7,701 |

Placement adds 1,995,388 raw-equal bytes (2.4% of `.text`). Its effect on window counts is much larger: 59,790 of the
68,249 raw-equal windows became raw-equal through placement. Read the raw-equal window count as "compiled body and placed
references match", not as "the compiler produced these bytes".

The figures before placement are upper bounds. A row registered with its references already filled in has no archived earlier body and
counts here as compiler output. 142 rows whose archived body had another extent or other code bytes also count with their present values.

## One compiled body credited at several addresses

63,734 windows share their compiled body with at least one other window. For each body the script resolves every relocation field in
the target and takes the most common destination vector as the reference. Differences from it:

| Measure | All | First-party | Dependency |
| --- | ---: | ---: | ---: |
| Windows with any other destination | 51,317 (17,081,051 B) | 3,270 (2,529,474 B) | 48,047 (14,551,577 B) |
| A site reaches an FDE of another length | 8,171 (4,840,721 B) | 1,018 (1,054,311 B) | 7,153 (3,786,410 B) |
| A site reads another `.rodata` constant | 1,084 (93,459 B) | 469 (21,395 B) | 615 (72,064 B) |

The first two rows include harmless cases: copies of one callee or one literal in several codegen units. They show exposure, not error.
Only the third row shows that the compiled source and the window differ. It compares the first byte of the objects read at the same site and
skips jump tables, so it is a lower bound: equal first bytes prove nothing, and vtables, GOT slots and `.data` are not compared.
The rows affected still match in code shape. A placement packet may have established the other constant separately; this count does not say
that it did not. The largest first-party sets are RE-001-node115-foundation-fde-twins (80 windows, 5,979 B), RE-010-alt-action-serializers (8 windows, 2,600 B), RE-010-i3919-exchange-rodata-got-placements (73 windows, 1,825 B), RE-010-i3919-exchange-serialize-field-pretty (9 windows, 1,809 B).
`basis.json` has the full list. Many are 25-byte serde `expecting` functions that differ only in their string.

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
- For the first-party windows that read another constant, record the source that has that constant, or retire the row.
- `identity` stays false for all 23 components. `total_function_windows` is not measured here.
