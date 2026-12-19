# RE-007-alt-serde-visitor-links: where do the masked operands of our Serde bodies point?

- Components: `action-wire` (#3912), `orderbook` (#3915), `risk` (#3916), `action-dispatch` (#3924)
- Target: Linux x86-64 hl-node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are unrebased ELF VAs.
- Claim status: destinations are predictions checked by whole-body comparison. No extent, gate or behavior is claimed.

## Question

885 registered visitor, serializer and formatter bodies matched #115 only after masking every relocation. Can the
operands be derived from the compiler's own symbols, so that the mask no longer hides a wrong string, table or callee?

## Method

`build.sh` rebuilds the twelve pinned ThinLTO census harnesses and the byte-census library. `extract.py` finds each
registered body in those objects and describes every relocation by its contents: import name, string, constant,
name table, jump-table arms, or callee body ([symbols.json](symbols.json)). It never opens the target.
`rebuild.py` then predicts a destination for each field and fixes all predictions before comparing any body:

| Rule | Confirmed | Refuted |
| --- | ---: | ---: |
| `import`: binding from [the external slot packet](../RE-002-node115-thinlto-external-slots-link/) | 1,934 | 0 |
| `jump-table`: every cell equals function start + compiled arm offset | 370 | 0 |
| `constant-pool`: the only aligned copy between the neighbouring merge pools' known entries | 669 | 0 |
| `unique-content`: one occurrence in the image | 155 | 0 |
| `link-order`: of several copies, the one near this object's jump tables in `.rodata` | 524 | 2 |
| `held-out-callers`: the copy used by the nearest outside function on both sides of the caller | 1,453 | 122 |

Counts are for the registered sources, before any correction. 1,435 fields got no prediction. "Outside" means not
one of the 885 windows. Link order is supported by the 370 jump tables, which are located by content alone: sorted
by function address, their addresses have 0 inversions.

## Results

869 windows (412,128 bytes) gained operands: 386,859 raw-equal bytes before, 407,430 after (+20,571). 503 are now
raw-equal without a mask, 366 keep a smaller mask and 16 are unchanged. `prior_candidate` keeps each old record.

| Component | Windows | Raw-equal windows | Raw-equal bytes gained |
| --- | ---: | ---: | ---: |
| `action-wire` | 325 | 167 | 6,507 |
| `orderbook` | 201 | 129 | 4,946 |
| `risk` | 309 | 200 | 6,901 |
| `action-dispatch` | 34 | 7 | 2,217 |

**85 registered sources had the wrong type kind.** #115 has separate helpers that load "unknown field `" and
"unknown variant `". 57 visitors registered as enums call the field helper, so they belong to structs, and 28
registered as structs call the variant helper. The mask hid this because both sources compile to the same
instructions. These windows now use the version with the observed kind; its names, tables and constants are
identical. Here the kind was chosen by observing the target, so for these 85 that operand is a correction and not
a prediction. The old choice remains under `refuted_predictions`.

156 windows used a census stand-in for a callee. They now use a harness source with the real Serde helper and
identical data operands. Where both kinds existed, the choice was again made by comparison.

## Controls

- `test_predictions_ignore_every_operand_in_scope` overwrites all operands of all 885 windows in the target with
  `0x7fffffff` and obtains the same predictions.
- 5,350/5,350 placed destinations shifted by +8 fail.
- A changed last jump arm or last table name has no candidate (50 of each).

## Limits

- Names in the census sources were originally read from the target. A confirmed string shows that content and copy
  agree with the rest of the body. It is not an independent discovery of the name. 25-byte description writers,
  where nothing else supports the name, are excluded and handled in
  [the sibling packet](../RE-007-alt-visitor-description-witness/README.md).
- 27 windows have refuted predictions that no available source resolves. Most are `serialize_entry` callees: the
  census value types produce a different instance from #115, so those value types are still wrong or unknown.
- Literals under four bytes are not placed. Remaining masks are mainly serializer callees (349), strings (242) and
  tables (178).
- 301 other windows in these components come from sources these harnesses do not build.
- Next: recover the `serialize_entry` value types, then the handler bodies of `action-dispatch`.

## Reproduce

```sh
B=research/work-items/RE-007-alt-serde-visitor-links
python3 $B/rebuild.py                 # replay from the frozen inputs, no compiler needed
python3 -m unittest -v tests/test_alt_serde_visitor_links_115.py
(cd $B && sha256sum -c MANIFEST.sha256)
$B/build.sh work/h                    # optional: regenerate compiler output (crates must be cached)
python3 $B/extract.py work/h | cmp - $B/symbols.json
```

[previous.json](previous.json) holds the original registry entries, frozen at `3caadc7b6` plus the sibling packet.
`rebuild.py --write` regenerates the packet and registry entries; run `make catalogue` after it.
Python 3.12.3, rustc 1.95.0 (59807616e 2026-04-14), Linux x86-64; see [offline.log](offline.log).
No captured code was executed.

## Owner correction (2026-12-19, risk lead, #3916)

The five `struct serialize BoleRateCurve` windows 0x23cc620, 0x23ccbc0, 0x44942a0, 0x537e6a0 and 0x537e7f0 move from `risk`
to `exchange` in previous.json, comparison.json and the fp-risk.json shard. Their code loads the field names `min_rate`,
`max_rate`, `kink_rate` and `kink_utilization`: the borrow-lend reserve `RateCurve`, which the reviewed RE-001 type table
(`type-owners.tsv`) gives to `component:exchange`. Bytes, placed.bin and window ids are unchanged; the replay of `build()`
reproduces placed.bin and the new comparison.json (offline.log).

Second correction, same day: the borrowLend action windows. The ten `Operation` / `[borrow, supply, repay, ...]` identifier
visitors (0x2691210, 0x3d440a0, 0x57c3760, 0x2691150, 0x3d44140, 0x2690fb0, 0x3d43d70, 0x57c35c0, 0x2690e20, 0x3d43f10) load the
variant names `borrow`, `supply`, `repay`, `withdraw` of `BoleOperation` and move to `exchange`; the three `BorrowLendField`
visitors (0x2869450, 0x467fba0, 0x534bf90) load the field names `operation`, `token`, `amount` of `BoleAction` and move to
`action-wire`. Both owners come from the reviewed RE-001 type table. The crate `src/node115-borrow-lend-codec`, which models
these names, is still listed under risk in research/components.json; that listing is not changed here.
