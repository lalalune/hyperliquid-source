# RE-001 · The Wave 3 and 4 Serde visitor reports

Target Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static replay on `f523530dd3508d077527c61a6bca4e9389341ac4` plus this change.

## Blocker

Both first-party Serde disjointness tests failed. The action-reader packet
reports four Wave 3 and 42 Wave 4 functions already held by their original
registry IDs. The report marks them `own=true` based on model roles and
previous reader packets (RE-002-node115-elf-rmp-action-readers/replay.py).
The full registry including shards has one owner on each complete interval.

The collectors now verify the two census cohorts against all shards. They
exclude a repeated report only when the active owner, prior candidate,
original compiler slice, model, relocation fields, ELF slice and active
placement agree. They check the exact ordered names from the model against
the PC-relative `.data.rel.ro` slice table and its RELATIVE pointers into
`.rodata`. Jump tables use signed offsets from their own base. The original
placement destinations are reapplied to the original code and compared
with the pinned placed body, retaining every surviving field. New census
generation continues to reserve all peer intervals.

## Two failures traced

* Wave 3 record 61, FDE `0x11504c4`, spans `[0x28691a0,0x28692ea)`.
  Action record 594, model 7, matches its 330 compiler bytes. The table
  at `0x643e1d8` names operation, token and amount. The direct call at
  `0x2869295` reaches `0x2cf1270`. Raw equality rises from 307 to 330 bytes
  in the existing placement. The reported caller FDE starts at `0x2021f80`
  and has two calls to this visitor.
* Wave 4 record 27 at `0x2878330` matches action record 597, model 14.
  The table names n and m. The original CompactEnum28 visitor and the
  active struct alternative have identical unlinked code. The direct call
  operand at offset 99 selects `0x17fbab0`. The earlier trial selected
  `0x17fbba0`. The remaining displacement at offset 80 still differs in
  all four bytes. The linked comparison remains 183 of 187 raw-equal.

## Why matching the unlinked bytes alone is insufficient

The five observed helper FDEs load Rust formatting strings beginning with
“unknown field” at `0x444c91` and `0x443106`. The three rejected helpers
load “unknown variant” at `0x43fdff` and `0x4365be`. The replay checks
each E8 destination, both RIP-relative LEAs and both literal prefixes.
RE-007-alt-serde-visitor-links/symbols.json identifies 30 original enum
options paired with field helpers in the selected alternative. Of these,
19 have a refuted variant destination and 11 are recorded as stand-in
replacements. The replay keeps those categories separate. All 19 changed
call operands fail even with the active relocation masks. Both dex-registry
byte-flip trials remain failures.

There are 40 existing raw matches and six partial placements. No relocation
masks, registry owners, historical classifications or attribution totals
changed. These are observations from the target. They do not establish
unique Rust type names, independent destination prediction, or a new match.

## Reproduce

From the repository root with Python 3.12.3 and the pinned capture,

```sh
p=research/work-items/RE-001-node115-first-party-serde-wave3-census/peer-reports
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py"
PYTHONPATH="$PWD:$PWD/tools:$PWD/tests" python3 -B -m unittest -v \
  test_first_party_serde_wave3_census_115 test_first_party_serde_wave4_census_115
```

`tests.log` preserves the original failures and unchanged suite results.
`replay.log` gives zero-based row and model indices, FDEs, tables, call
targets and raw counts before and after placement. Each wave rejects 22
detached controls covering report identity, partial extents, ownership,
prior pointers, compiler input, names, relocation fields and callee choice.
The replay's optional argument writes the hash-checked TSV with the wave,
census row, ID, range, FDE, action row, model, table, callee, source choice,
placement row, evidence path and SHA-256 values of the original compiler
body, active input and target. No compiler rebuild or node execution.
