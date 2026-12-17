# RE-002 · clap FlagBuilder cleanup

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reconstruct the [377-byte registered FlagBuilder conversion](windows.json)
at 0x165b550 from the [clap 2.34.0 vendor exercise](../RE-002-node115-clap-usage-link/README.md).
The [compiler section](source-code.bin) matches 351 bytes before
linking. All 377 [linked bytes](linked-code.bin) match unmasked.

## Independent placement

* Seven Base drops have identical shape. Only 0x165b860 starts an
  aligned Base, Valued and tuple sequence. A separate Arg drop at
  0x165b7c0 precedes it. Its six fields bind independently and the
  full body matches. The intervening Colorizer between FlagBuilder
  and Arg has a slot named by disjoint methods.
* Preserve the other Arg candidate at 0x1675240. It belongs to a
  different six-section sequence with extra String and IO error
  drops. Both Arg methods have a direct call to the local Base
  and a distinct set of cleanup destinations. Five further calls
  from independent conversion methods corroborate the two sets.
* The Base conversion has both a unique matching body and a unique
  GOT pointer identified from separate callers. In total six
  references use 624 sites in 123 disjoint FDEs. The
  [report](linked-comparison.json) records both groups and the
  measured unwind profile including 24 LSDA bytes. Witnesses
  receive no credit here.

## Verification

[Replay](rebuild.py) applies five GOTPCREL and two PLT32 fields
before reading the measured method. All seven perturbations by
eight and the one-byte shift fail. Substituting each of the six
other Base addresses fails with 20 combined differences.

```sh
p=research/work-items/RE-002-node115-clap-flagbuilder-cleanup-link
CARGO_BUILD_JOBS=1 python3 -B "$p/rebuild.py" --build-dir work/clap-vendor
python3 -B "$p/rebuild.py" --objects work/clap-vendor/target/release/deps
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_thinlto_std_vendor_census_115 -v
```

Both offline builds reproduced all hashes. Separate checks verified
the registry identity against a1b5a7fa6, source and target hashes,
all fields and disjointness. Four vendor census tests passed.
No captured executable was run.
