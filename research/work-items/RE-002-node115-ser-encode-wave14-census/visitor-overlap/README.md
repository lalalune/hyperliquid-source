# RE-002 #3929 · Repeated MessagePack comparisons in three serialization censuses

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reproduced on `2d8068d8a99324d9598f73eca6280f8bb9397f2d`. Rechecked on
`953d012e6ac812a6c4d9daa1731c7dfeca45ae1d`, which includes the
[reader evidence helper](../../RE-002-node115-rmp-serde-any-inner-census/reader-overlap/README.md).

## Observations

All three ledgers rejected existing windows after further reader reports
recorded the same complete .text FDEs. A scan of the registered owners
and the reports consumed by each census found the following overlaps.
The last three report columns count ELF RMP reader models.

| Census | Registered | Distinct repeated FDEs | RE-005 archive | RE-010 decoder | Action | Message | Struct |
|---|---:|---:|---:|---:|---:|---:|---:|
| Wave 14 | 266 | 82 | 36 | 77 | 7 | 9 | 7 |
| Visitor defaults | 18,911 | 3,649 | 0 | 0 | 1,106 | 2,817 | 1,126 |
| Visitor layouts | 9,273 | 1,257 | 0 | 0 | 855 | 573 | 230 |

The first collisions are useful checks. Indices start at zero.

* Wave 14 window 1 at `0x14a9620` is the 154-byte rmp-serde error
  constructor. Archived record 5 and current decoder record 13 choose
  sources 5 and 11 respectively at the same byte offset 919. The
  three reader models are 34, 18 and 13.
* Defaults record 51 at `0x15139d0` is a 110-byte `visit_bool` body.
  Action record 17, message record 16 and struct record 16 select
  models 377, 657 and 298. The live linked slice starts at offset 347
  in the visitor-runs archive.
* Layouts record 73 at `0x22adb40` is a 132-byte `visit_bytes` body.
  Action record 235 selects model 586. Its `own` flag is true. The live
  visitor-runs slice starts at offset 1,753.

## Decision and limits

The ledgers skip a report row only after confirming the existing owner
for this comparison, the full interval, the pinned peer input, the
original compiler bytes and relocation fields, and the #115 target
slice. The visitor checks follow the live record through archived and
inline prior candidates to its precise census index. They verify the
linked or partially placed bytes at every step, including successful
TSV predictions and intermediate segment placements. Incomplete or
unverified intervals remain in the peer scan. Both visitor scans also
include the other registered owners in the sharded registry.

The [static replay](replay.log) compares every indexed model to its
compiler archive, checks 6,843 repeated records across 4,988 FDEs and
rechecks all 169 failed TSV predictions against the ELF. It exercises
11 census/report pairs, 10 visitor placement paths and both TSV failure
flags. Corrupt paths, hashes, partial extents, altered compiler inputs,
relocations, prior owners and wrong placement offsets are rejected.

Of the 6,730 reader rows, 4,794 carry `own=true`. The reader replays
derive that flag from a model role and earlier reader coverage. It
does not establish a new registry owner. Shared compiled shapes
cannot settle unique Rust generic identities or original crate
provenance. No credit, flags, pre-existing comparisons, tests or
registry records changed. No harness rebuild, captured execution
or full-node equivalence claim.

## Offline reproduction

Run from the repository root. The optional TSV contains census, peer
path, peer row, model or source locator, peer flag, census index, id,
start, exclusive end, compiler SHA-256, ELF SHA-256, live source SHA-256
and live evidence path. [Test log](tests.log) includes the baseline
failures and all ten tests after the change.

```sh
p=research/work-items/RE-002-node115-ser-encode-wave14-census/visitor-overlap
python3 -B "$p/replay.py" work/visitor-overlap.tsv
sha256sum work/visitor-overlap.tsv
PYTHONPATH="$PWD:$PWD/tools:$PWD/tests" python3 -B -m unittest -v \
  test_ser_encode_wave14_census_115 test_serde_core_visitor_defaults_census_115 \
  test_serde_core_visitor_layouts_census_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
