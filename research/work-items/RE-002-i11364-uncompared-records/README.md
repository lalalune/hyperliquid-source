# RE-002 #11364 · Unwind records of #115 functions that are not compared, with their sizes

- Component ID: unwind records across components (delivery area 4 of #3929, issue #11364)
- Target: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: none; registry input is `research/catalogue/byte-coverage.json` SHA-256
  `6f9bde5c78524c3cd3b364d36f8a5bc11c31fc299b3ee4524912f233b2f6b4db` (catalogue commit `35d79be11c`), the same file and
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
| Compared (catalogue `6f9bde5c`) | 129,690 | 7,323,664 | 48,565 | 2,233,595 |
| **Not compared** | **5,623** | **480,016** | **4,117** | **433,743** |

The bulk comparison counted 120,961 compared functions at its snapshot; the catalogue now lists 8,729 more. History of
this list: 7,384 rows at catalogue `9c18d6e5` and 7,307 at `ce2bf64f` (2026-12-19); 5,623 at `6f9bde5c`
(2026-12-23). Between the last two, 1,684 `no-window` rows, 5 `not-qualified` and the one `partial` row
(`0x141b1e0`) became compared, 30 `no-window` rows got a window that is not relocation-qualified, and 6 compared FDEs
lost their window and are listed again (`0x21d8d70`, `0x275dbc0`, `0x3b627f0`, `0x3b62920`, `0x434af20`, `0x518d280`;
the catalogue no longer lists a window at those starts).

Not compared, by reason (`code bytes` is the sum of the FDE ranges):

| `why` | Functions | FDE bytes | Tables | Table bytes | Code bytes |
| --- | ---: | ---: | ---: | ---: | ---: |
| `no-window`: no catalogue window overlaps the range | 5,520 | 472,636 | 4,029 | 429,441 | 11,359,529 |
| `not-qualified`: a window spans the range, but code differs outside relocation fields | 103 | 7,380 | 88 | 4,302 | 76,004 |
| `partial`: windows overlap the range, none spans it | 0 | 0 | 0 | 0 | 0 |

By CIE: 1,506 use CIE 0 (no personality, no table; 106,464 FDE bytes) and 4,117 use CIE 1 (`zPLR`, every one with
a table; 373,552 FDE bytes). None uses CIE 2: every FDE of the third CIE is compared.

Observations from the list:

- The `no-window` functions are large: median code size 1,087 bytes, six over 60 KB; together 11.4 MB of code,
  against 472,636 FDE bytes. Their records follow when their code is matched (the `[hard]` item of #11364); the largest
  tables are at `0x3b2db30` (2,817 bytes), `0x3b3a5a0` (2,693), `0x55ea030` (2,353).
- The 103 `not-qualified` windows come from 30 packets, most from RE-002-i3929-harness-same-extent-wave2 (27) and
  -census (17), RE-002-hyper-executor-spawn (4), RE-006-node115-orderbook-p03-user-sweep-58f9f90 (4) and
  RE-002-rayon-root-joins (3); for 18 of them the registry no longer lists the catalogue's window id (the catalogue is
  generated and lags the registry). Their code is registered with non-relocation differences, so compare.py's binding
  rule cannot bind a compiled record to them.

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

Rewrite the list after each catalogue regeneration, so that it shrinks with the registry; give the 103 `not-qualified`
windows' packets a relocation-qualified body or leave them listed here.
