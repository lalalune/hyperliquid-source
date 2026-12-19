# RE-002 #11364 · Unwind records of #115 functions that are not compared, with their sizes

- Component ID: unwind records across components (delivery area 4 of #3929, issue #11364)
- Target: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: none; registry input is `research/catalogue/byte-coverage.json` SHA-256
  `ce2bf64f9382d3c4b30cab4522db41f6a7870a3334745cb52afcc0dc72918ae6` (catalogue commit `8775aef30d`), the same file and
  rule [compare.py](../RE-002-node115-unwind-comparison/compare.py) uses
- Claim status: observation (every row: FDE range, record sizes, CIE, why it is not compared, all read from the node's
  `.eh_frame` / `.gcc_except_table` and the catalogue); no inference about the functions themselves
- Scope included: all 135,313 FDEs of the node's `.eh_frame`. Excluded: the verdicts of compared functions (those are
  in [RE-002-node115-unwind-comparison](../RE-002-node115-unwind-comparison/README.md) and
  [RE-002-i11364-build-variants](../RE-002-i11364-build-variants/README.md)); whole-section comparison.
- No window is registered and no gate changes.

## Question

#11364 closes when "every compared function has an unwind result, the records of functions that are not compared are
listed with their size, and the final node's sections are compared as whole sections". Which FDEs are not compared,
how large are their records, and why are they not compared?

## Result

A function is *compared* when the catalogue lists a relocation-qualified window over exactly its complete FDE range
(compare.py's `registry_windows`; verify.py derives the same set from the catalogue bytes and requires it equal to
that function's result). [uncompared.tsv](uncompared.tsv) lists every other FDE: `start`, `end` (VA), `fde_bytes`
(16 + call-frame program, as compare.py counts), `lsda_bytes` (exception table without alignment, 0 if none),
`cie` (index of the CIE in `.eh_frame` order) and `why`.

| Group | Functions | FDE bytes | Exception tables | Table bytes |
| --- | ---: | ---: | ---: | ---: |
| All of #115 | 135,313 | 7,803,680 | 52,682 | 2,667,338 |
| Compared (catalogue `ce2bf64f`) | 128,006 | 7,197,052 | 47,448 | 2,154,539 |
| **Not compared** | **7,307** | **606,628** | **5,234** | **512,799** |

The bulk comparison counted 120,961 compared functions at its snapshot; the catalogue now lists 7,045 more. (The
list written from catalogue `9c18d6e5` two hours earlier had 7,384 rows; 77 have been compared since: 75 `no-window`,
2 `not-qualified`.)

Not compared, by reason (`code bytes` is the sum of the FDE ranges):

| `why` | Functions | FDE bytes | Tables | Table bytes | Code bytes |
| --- | ---: | ---: | ---: | ---: | ---: |
| `no-window`: no catalogue window overlaps the range | 7,228 | 601,124 | 5,170 | 509,282 | 13,310,861 |
| `not-qualified`: a window spans the range, but code differs outside relocation fields | 78 | 5,456 | 63 | 3,464 | 60,187 |
| `partial`: windows overlap the range, none spans it | 1 | 48 | 1 | 53 | 451 |

By CIE: 2,073 use CIE 0 (no personality, no table; 141,744 FDE bytes) and 5,234 use CIE 1 (`zPLR`, every one with
a table; 464,884 FDE bytes). None uses CIE 2: every FDE of the third CIE is compared.

Observations from the list:

- The `no-window` functions are large: median code size 944 bytes, six over 60 KB; together 13.3 MB of code, against
  601,124 FDE bytes. Their records follow when their code is matched (the `[hard]` item of #11364); the largest
  tables are at `0x3b2db30` (2,817 bytes), `0x3b3a5a0` (2,693), `0x55ea030` (2,353).
- The 78 `not-qualified` windows belong to 12 packets: RE-002-i3929-harness-same-extent-wave2 (39),
  -census (26), -wave3 (4), and one each of RE-002-i3929-hyper-itoa-census, RE-007-risk-oracle-special-duration,
  RE-010-p15-bookflags-abci-copy, RE-007-risk-margin-vec-writer, RE-007-risk-builtin-tier-aligned,
  RE-007-risk-spot-price-route, RE-001-node115-l1-ust-row, RE-007-risk-oracle-bin,
  RE-012-i3911-writer-iterator-cleanup. Their code is registered with non-relocation differences, so compare.py's
  binding rule cannot bind a compiled record to them.
- The one `partial` FDE is `0x141b1e0..0x141b3a3`; window `node115-fp-abci-low-root-timestamp-suffix-141b1ff`
  covers `0x141b1ff..0x141b3a3`, its tail.

## Reproduce

```sh
python3 research/work-items/RE-002-i11364-uncompared-records/verify.py          # ~25 s, no compiler
python3 research/work-items/RE-002-i11364-uncompared-records/verify.py --write  # rewrite from the current catalogue
```

With the pinned catalogue, verify.py requires uncompared.tsv and summary.json byte-equal to the list it derives. Once
the catalogue changes (the registry grows on main) it reports instead how many rows changed class, e.g.
`no-window->compared`, so the list can be rewritten. Five negative controls must pass (offline.log): a compared window
removed from the catalogue must be listed; the same window marked not relocation-qualified must be listed
`not-qualified`; a new exact qualified window over a `no-window` FDE must remove its row; a window one byte short of
its FDE must make it `partial`; a committed list with one size changed must not equal the derived list.

## Next

Rewrite the list after each catalogue regeneration, so that it shrinks with the registry; give the 78 `not-qualified`
windows' packets a relocation-qualified body or leave them listed here.
