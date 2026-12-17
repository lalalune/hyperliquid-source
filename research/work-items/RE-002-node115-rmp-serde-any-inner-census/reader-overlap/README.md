# RE-002 #3929 · Repeated MessagePack reader intervals

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `c699661226e405794cbd4eff8c275d121ca4e4dd`. Rechecked on
`61299757dec38dec3f8a3a54a38ec7fc91842af6`. Static work only.

The five censuses matched 3,939 disjoint intervals. The tests then found
peer reports starting at 0x14a9ad0, 0x14b6870, 0x14a1970, 0x22a4c00 and
0x14ac270. Counting every record from six reports gives the following
repeated **complete** intervals. There are no registry or credit changes.

| Census | Records | Distinct #115 FDEs |
|---|---:|---:|
| any-inner | 721 | 695 |
| any-num | 1,312 | 1,022 |
| json-monomorph | 641 | 433 |
| opaque-containers | 15 | 12 |
| std-visitors | 157 | 157 |
| Total | 2,846 | 2,319 |

## Identity checks

Each census reads the same helper in this directory. It requires the
actual pinned peer file at its exact path, the live id and extent, the
hash of the target ELF slice, and the original compiler slice and
relocation pointer in the census. It follows archived and inline prior
candidates, replaying each source against the target using only the
recorded relocation fields. Direct links must have the same extent and
digest in their identified placement record. The existing census and
registry checks remain active.

* 2,160 rows come from RE-010-alt-action-deserializers and 173 from the
  frozen RE-005 first-decoder-record. Their source indices select the
  same compiler bytes with matching relocation offset, type, width and
  addend. The archived input is the verified 1,452,405-byte prefix of the
  current decoder pack, as in the [Wave 18 check](../../RE-002-node115-revm-alloy-wave18-census/README.md).
* The ELF RMP action, message and struct reader reports contribute
  168, 214 and 121 indexed models. Their compiler bodies, ELF hashes and
  raw comparison counts agree. In 25 records, 33 PC32 addends differ.
  The model uses -4 for the table itself. The census uses a section
  addend. For each difference the encoded displacement plus the address
  immediately after the field locates the table in #115 .rodata. Every
  signed 32-bit entry added to its table address produces the model's
  destination relative to the same function start.
* Ten JSON reader seed rows have `new=false`. The stored input and linked
  bytes independently equal the census compiler body and #115 target slice.

These are repeated comparisons at the same addresses. Eight decoder
symbol labels differ. Five pair unknown_field and unknown_variant, and
three pair deserialize_option with Option::deserialize. The report logs
both names. Equal compiler bytes do not settle a Rust generic identity,
a callee name or which package originally supplied code to the node.
The reports' own flags, previous results and live placements are unchanged.

## Replay

From the repository root with Python 3.14, set `p` below. The optional
output file of `replay.py` receives the complete tab-separated ledger.
Its fields are census, peer path, record index, peer source locator, census
index, window id, start, exclusive end, original body hash, target hash,
live body hash and live evidence path. The log records the registry digest
at capture time. Future placement changes require rechecking the ledger.

```sh
p=research/work-items/RE-002-node115-rmp-serde-any-inner-census/reader-overlap
python3 -B "$p/replay.py" work/rmp-reader-overlap.tsv
sha256sum work/rmp-reader-overlap.tsv
PYTHONPATH="$PWD:$PWD/tools:$PWD/tests" python3 -B -m unittest -v \
  test_rmp_serde_{any_inner,any_num,json_monomorph,opaque_containers,std_visitors}_census_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Replay](replay.log) checks exact .text FDE membership and rejects changed
reports, paths, target and source identities, shifted boundaries, partial
extents, replacement pointers and table entries. [Tests](tests.log) retain
the original failures and the two groups rerun offline. No harness rebuild,
captured execution or full-component equivalence is claimed.
