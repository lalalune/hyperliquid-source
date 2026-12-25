# RE-002 / #11391: node #115 crates hold 16 code objects each, so codegen-units is 16

- Component ID: `foundation` (build provenance, build plan field `profile.codegen_units`).
- Target: Linux x86-64 node #115, 105,896,032 bytes, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base: `origin/main` `572e03b117`.
- Claim status: observation (function order of four first-party crate windows, 113,003
  functions; nine controlled builds) and a scoped inference (`codegen-units = 16`, the
  release default, for these four crates). No byte window, coverage or gate is added.
- Question (#11391 "Find independent discriminators for codegen units"): earlier packets
  excluded 1 unit and gave lower bounds of 11, 9, 10 and 8 for the l1, base, node and
  node-bin windows. They had no upper bound. Is there a signal that counts objects?
- Answer: yes, the order of the functions. The `base` crate shows **16** objects at every
  setting of the estimator. The three large crates show 16 to 20, and 16 or 17 at the
  strictest setting. Builds with 8, 32 and 64 units give 7 to 11, 23 to 27 and (at penalty
  8 and 10) 53 to 56.

## Reproduce

From the repository root, offline, Python 3.12 with capstone and numpy:

```sh
p=research/work-items/RE-002-i11391-object-order
python3 -B $p/objects.py -v            # census of #115, one line per object
python3 -B $p/verify.py                # recompute, controls, manifest (about 15 s)
# controls (rustc 1.95.0, no downloads)
python3 -B $p/harness.py --build work/i11391-mod
UNITS="8 16 32 64" OUT=$PWD/work/i11391-cguc \
  bash research/work-items/RE-002-i11391-codegen-units-sweep/cgu_build.sh
c=work/i11391-cguc
python3 -B $p/verify.py --harness work/i11391-mod $c/8=8 $c/16=16 $c/32=32 $c/64=64
```

Nothing is executed: neither #115 nor the control programs. The recorded 16-unit root was
`work/i11391-knob/base` (`RE-002-i11391-llvm-knob-pairs/knob_build.sh`), which has the
same settings as `cgu_build.sh` at 16.

## Method

Two facts were checked on builds whose objects are known (`harness.json`):

1. **Object order.** The functions of the linked executable follow the post-ThinLTO
   objects sorted by file name: 0 descents in all eight builds listed there.
2. **Name order.** Inside one object the functions are sorted by mangled symbol name.
   Between 1 and 44 neighbouring pairs of 3,667 to 4,404 functions break the order
   (at most 1 %), after the hash is cut and all `core::ptr` drop glue is one key.

So one object is one ascending pass over the symbol names, and the next object starts
again. `RE-015-node115-constants-cgu-order` saw the same rule in one small crate.

`objects.py` reads the functions of a window from `.eh_frame_hdr`. `names.json` holds
the symbol paths that the registry labels of reviewed windows give (26,000 of 113,000
functions with the next rule applied). Three rules keep unreliable names out:

- A function may carry any name seen on an identical masked body in the window (six at
  most), because a label can come from a twin.
- Default methods of `serde_core::de::Visitor` are dropped. A derived visitor has the
  same body under a local name, so such a label does not give the sort position.
- Names from comparison harnesses are dropped (crates without a Location in #115).

`passes` finds the cheapest split into ascending passes. Each new pass costs a penalty,
each named function that does not fit costs 1. The penalty is varied from 8 to 20.

**Windows.** These are the four crates of `RE-002-i11391-location-copy-census`. Objects of
dependencies next to a window are small (a few kB to 50 kB) and belong to other crates.

| Window | Functions | Between |
| --- | --- | --- |
| `base` | `0x146b5b0..0x1607640` | axum and base64/blake3 |
| `node-bin` | `0x17b0bc0..0x2e4dac0` | h2 and http |
| `l1` | `0x2f340b0..0x47359e0` | k256 and log/log4rs |
| `node` | `0x47882d0..0x5ba7d60` | miniz_oxide/mio and openssl |

## Results (`objects.json`)

| Window | Functions | Named | Passes at penalty 8 / 10 / 12 / 16 / 20 | Misfits at 16 |
| --- | ---: | ---: | --- | ---: |
| `base` | 3,815 | 2,002 | **16 / 16 / 16 / 16 / 16** | 101 |
| `node-bin` | 33,387 | 8,759 | 20 / 19 / 19 / 17 / 17 | 927 |
| `l1` | 44,941 | 9,775 | 19 / 18 / 18 / 17 / 16 | 634 |
| `node` | 30,860 | 7,295 | 20 / 18 / 18 / 17 / 17 | 585 |

The 16 `base` objects start at `0x146b5b0`, `0x148a230`, `0x149ec40`, `0x14bbb50`,
`0x14d00e0`, `0x14e5d60`, `0x14fcb60`, `0x15125f0`, `0x1531aa0`, `0x1543f00`, `0x155c540`,
`0x1572d20`, `0x15965d0`, `0x15b4fc0`, `0x15ced70` and `0x15e95b0`. A start is the first
named function of a pass, so the real border lies between it and the named function
before. The objects have 74,848 to 145,584 bytes: similar sizes, as expected when rustc
merges modules down to the unit limit.

Controls on builds. Names were thinned to the state of #115 (47 % unnamed, 10 % replaced by
an unrelated name), three random draws each:

| Build | Objects in the link | Passes at penalty 8 to 12 | at 16 and 20 |
| --- | ---: | --- | --- |
| 80-module probe, 8 units | 8 | 7 to 11 | 7 |
| 80-module probe, 16 units | 15 | 15 | 14 to 15 |
| 80-module probe, 32 units | 28 | 26 to 27 | 23 to 24 |
| 80-module probe, 64 units | 59 | 41 to 56 | 13 to 21 |
| requests harness, 8 units | 8 | 8 | 8 |
| requests harness, 16 units | 16 | 14 | 14 |
| requests harness, 32 units | 30 | 16 to 20 | 13 to 14 |
| requests harness, 64 units | 34 | 16 to 20 | 13 to 14 |

**Independent check in #115.** `RE-002-i11364-fde-object-boundaries` lists the functions
whose `.eh_frame` record carries end-of-object padding. Each is the last function of an
input object, and the split does not use them. 33 of them lie in the four windows. After
**29 of 33** a pass starts, or the window ends, within 7 named functions:

| Window | Known object ends near a pass start | Share of positions that near by chance |
| --- | ---: | ---: |
| `base` | 5 of 5 | 12.0 % |
| `node-bin` | 7 of 8 | 2.9 % |
| `l1` | 7 of 9 | 2.6 % |
| `node` | 10 of 11 | 3.5 % |

The other four are 9, 12, 46 and 47 named functions away (`0x4730610`, `0x3ee5970`,
`0x4d2ec40`, `0x1d5c200`); names are sparse or doubtful there.

**Correction.** A padded FDE is the last record of its object, not always its last function:
functions without a personality can follow it (`RE-002-i11391-dependency-unit-order`,
"Correction"). With that reading 30 of the 33 marks have a pass start exactly where the object
must end, and the four misses above are among them. The numbers here are kept as recorded.

The limit of 7 was chosen after the distances were seen, so it is not a blind test. The
result does not hang on it: 17 of 33 have distance 0 and 25 of 33 at most 2.

A second check was tried and dropped. Two copies of one panic Location cannot share an
object, so no copy pair may fall inside one pass. `base` had 0 such pairs of 40, but two
of three equal partitions of the window also had 0 (the third had 10). In the other
windows 1 of 129, 3 of 27 and 1 of 23 pairs did fall inside one pass, about as many as in
equal partitions. The check does not support or refute the count.

Controls in `verify.py` on the `base` window: removing one of the 16 objects gives
15 (14 for `0x15125f0`, whose neighbours then form one ascending pass), repeating any one
gives 17, and shuffled function order does not give 16.

## Inference

- `codegen-units = 16` for the `base`, `l1`, `node` and `node-bin` crates. 16 is Cargo's
  release default. Fewer than 11 is excluded for `l1` by the Location records. More than
  16 would need every one of these crates to stop at about 16 visible objects by chance,
  while a crate with enough modules shows 23 to 27 at 32 units.
- The same value in all four crates means that no per-package override is needed for them.
- A harness may still need another unit count to reproduce one function. A function depends
  on what shares its unit, and a small harness spreads code differently from the node.
  Counts such as 4, 12 or 14 in other packets describe the harness, not #115.

## Limitations

- The requests harness has only about 35 modules, and most of its extra objects at 32 and
  64 units hold a few functions. The estimator misses such small objects. It counts large
  ones, so a #115 crate could hold a few more tiny objects. At 32 and 64 units
  this harness gives 13 to 20 passes, the range of the three large crates. For those the
  value rests on their many modules and on the agreement with `base`, not on the count alone.
- For the three large crates the count is a range, so 17 is not strictly excluded. At
  penalty 16 `l1` splits `0x39406e0` and `0x3968570` inside one name group
  (`106_<serde..private..de..content`), and `node-bin` (`0x25c5720`) and `node`
  (`0x50aacd0`) split between two groups of `serde..private..ser..content` names. Labels
  taken from twins are least reliable there. Without that split each count is 16.
- That `0x146b5b0` belongs to `base` and not to axum rests on its size (126,080 bytes,
  axum objects next to it have at most 11,136) and its 87 drop-glue functions.
- Dependency crates were not counted. An override for a dependency stays possible.
- The names depend on registry labels at the base commit. `objects.py --names` refreshes
  them; the counts may then move within the ranges above.

Next question: use the object starts to place unplaced functions in their unit, and count
the objects of large dependencies such as tokio and revm.
