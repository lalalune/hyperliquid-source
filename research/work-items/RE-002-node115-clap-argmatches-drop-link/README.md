# RE-002 · clap ArgMatches and boxed subcommand cleanup

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Rebuild a registered rust-core drop at 0x163ad40 and a new rust-core
drop at 0x163b370 from the [clap default-feature build](../RE-002-node115-clap-default-errors-link/README.md).
The [source bytes](source-code.bin) match 148 of 181 and 66 of 86
bytes respectively. All 267 [linked bytes](linked-code.bin) match
unmasked.

## Independent placement

* The [inputs](windows.json) require two complete unwind intervals.
  Each has two compiler definitions with identical symbols, bytes and
  fields. Retain both. The archived ArgMatches section has one local
  placement. Box has two. Only 0x163b370 sits between five aligned
  matching sections from the same compiler unit in the same order.
  Both reciprocal calls follow directly from these placements.
* The CLI RawTable specialization is 381 bytes and has no matching
  FDE in the region. Its clap counterpart has a different symbol
  hash. A separate clap ArgMatches drop shares the opening 25 bytes
  and first field role. That caller and a SubCommand drop both
  identify the same 383-byte RawTable helper at 0x1666250.
  The clap helper matches fully using four independent allocator
  references. Placing the CLI helper there gives 303 differences
  including the length gap. The [report](linked-comparison.json)
  retains this negative. The helper receives no credit here.
  Original symbol hash identities remain inferred.
* Eleven other fields use 193 sites in 61 disjoint FDEs. Neither
  measured entry supplies witness operands. Both unwind profiles
  are retained, including 44 LSDA bytes.

## Verification

[Replay](rebuild.py) applies nine GOTPCREL and five PLT32 fields.
All 14 eight-byte perturbations fail with 16 combined differences.
Both one-byte shifts and all 25 alternate bindings fail. The latter
include the other possible Box address and differ by 69 bytes
combined.

```sh
p=research/work-items/RE-002-node115-clap-argmatches-drop-link
CARGO_BUILD_JOBS=1 python3 -B "$p/rebuild.py" --build-dir work/clap-default
python3 -B "$p/rebuild.py" --objects work/clap-default/target/release/deps
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_thinlto_wave2_census_115 -v
```

Two offline builds reproduced all three output hashes. Independent
checks verified source and target intervals, placement and
disjointness. Registry checks accepted identical reintegration
and rejected conflicts in ID, start and digest. Four Wave 2 tests
passed. No captured executable was run.
