# RE-009 • Exact checkpoint lookup starts at the database home

Target Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working tree based on `043140db1f03cf49f10d462436a5f385ad28abb3`.
The change covers `src/node115-db/src/db_home.rs`, the checkpoint-home
and integration tests, and the independent fixture in this packet.

## Observations

All three scans format a single argument plus the eleven bytes
`/checkpoint` from 0x434739 before the directory test. The formatter
callbacks pass the home string through 0x1696d50 and the single argument
template at 0x43b857. Slots 0x64df6e8, 0x64e0928 and 0x64e0968 resolve to
formatting, the directory predicate and directory-only listing. All three
listing locations resolve to db/src/db_home.rs, line 21, column 24.

| FDE start | Formatter | Directory test | Listing | Global file test | EVM file test |
| --- | --- | --- | --- | --- | --- |
| 0x25d3f20 | 0x25eb3b0 | 0x25d3f95 | 0x25d3fb1 | 0x25d43c6 | 0x25d4428 |
| 0x59ffa30 | 0x5a2edc0 | 0x59ffaa5 | 0x59ffac1 | 0x59ffed6 | 0x59fff38 |
| 0x4468e30 | 0x44dbed0 | 0x4468e8f | 0x4468eae | 0x44692a6 | 0x4469308 |

The first two functions save the requested height at stack offset 0xe8,
reload it at +0xa42 and compare it against the last word of each 32-byte
row at +0xaaf. Capstone decoded all 762 instructions of each 3,467-byte
body. At 102 instructions the differing bytes are confined to a decoded
four-byte RIP displacement or direct control transfer. Of these, 79
reference the same address and 23 have distinct destinations. Each pair
is recorded in [records.json](records.json). The third scan has 646
instructions across 2,960 bytes. These comparisons between target copies
supply no Rust byte credit. Distinct destinations still require individual
analysis.

Each global marker check branches to the [typed fallback](../RE-009-node115-db-shard-guards/README.md)
on failure. Both forms and the retry at 0x1693036 use 0x64e0950 → 0x1500d20.
This has the same two metadata lookups and error path as the
[directory predicate](../RE-009-node115-db-hub-ownership/README.md) with a
different mode comparison, 0x8000 for regular files instead of 0x4000 for
directories. Both complete 291-byte bodies match independently authored Rust
after masking only four-byte compiler PC32, PLT32 and GOTPCREL fields.
Only the regular-file predicate is new to the registry.

## Interpretation and limits

DbHome::find_checkpoint_at and discover_checkpoints now use the same
outer directory as load_latest_checkpoint. The low-level functions
candidates and find_checkpoint still accept an already formatted directory.
The application wrapper continues to use standard Rust path joins and
stable filesystem observations. The comparison fixture models the two
metadata calls. Races, invalid UTF-8, error propagation, arbitrary path
spellings and the linked build-mode initializer remain outside the
equivalence claim. The synthetic marker check follows file symlinks.

Three 61-byte formatter callbacks have instruction differences. The
parent preparation differs at the UTF-8 test. Its error closure measures
108 bytes versus 115. The packet retains these mismatches alongside the
[raw Rust bodies](rebuilt.hex). It establishes no full scan, snapshot
content, native RocksDB, transitive callee or linked-image identity.

## Evidence

Change types: non-ui

Test results: Linux x86-64, rustc 1.95.0, ThinLTO with overflow checks,
Python 3.14.10, Capstone 5.0.7. Run from the repository root.

```sh
v=research/work-items/RE-009-node115-checkpoint-home-selection
bash "$v/check.sh"
for crate in node115-db node115-checkpoint-discovery; do
  for flag in '' --release; do
    cargo +1.95.0 test --offline --locked $flag --manifest-path "src/$crate/Cargo.toml"
  done
done
(cd "$v" && sha256sum -c MANIFEST.sha256)
```

Proof of change: The original wrapper accepted a completed decoy directly
under the home. The regression now rejects the decoy, rejects a directory
named like the global marker, accepts an uppercase EVM marker under
checkpoint/5000, agrees across all three entry points and rejects a missing
height. Both profiles passed 28 database and five discovery tests. The
fixture also checks both marker names with missing, regular, directory,
file-link and dangling-link cases. The verifier rejects 31 changed target
values and a corrupted entry in each matched Rust function.

Runtime logs: [Original failure, corrected tests and object comparisons](validation.txt).
Only locally built code and synthetic files were used.
