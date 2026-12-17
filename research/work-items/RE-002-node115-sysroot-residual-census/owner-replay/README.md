# RE-002 #3929 residual census owner replay

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The shared census test found 143 of 148 historical placements. Storage wave 4
added a candidate above the earlier records at 0x3d9e820, 0x43cd5b0,
0x44e56d0 and 0x59dbff0. Sysroot peer wave 20 did so at 0x5953240.
The replay checks both versions against the pinned comparison and node.
The SHA-256 over the five previous registry objects uses ascending start
order, sorted JSON keys and compact separators. The three child-order
placements in #11320 have separate prior records and checks.

The second failure compared 338 current registrations with 124 historical
registrations. To reproduce `owners.tsv`, read `research/byte-windows.json`
and each listed shard at the commits in `offline.log`. Keep starts in
`../residual-verdicts.json` whose verdict differs from `std`. Join the two
sets by start, sort numerically and use a dash for an absent ID. The test
checks the exact map, all 340 node FDE ends, and the original 124 claims.
There are 216 additional starts. Six upper twins were retired because
masked fields reach different targets. Four have new candidates from
the separate L1 map library build. Two remain unregistered.

Of the 338 current candidates, 38 are raw equal and 291 more match after
applying the recorded relocations. Six same-extent wave 3 and three wave 2
candidates still differ outside those fields. The replay requires every
observed mismatch offset. Relocation qualification alone leaves target
identity open. This check grants no new coverage or component credit.

Run from the repository root with the Python test dependencies available.

```sh
PYTHONPATH=$PWD:$PWD/tools:$PWD/tests python3 -B -m unittest -v \
  test_sysroot_import_placements_115 test_sysroot_residual_census_115
```

The log retains the original two failures, the Git comparison, both test
modules after repair and in-memory negative controls. Local checkout paths
are omitted. All checks read the captured node as data only.
