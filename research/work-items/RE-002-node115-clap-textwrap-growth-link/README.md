# RE-002 · clap add_arg_ref and textwrap RawVec growth

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reconstruct the [registered 1,325-byte caller](windows.json)
at 0x162cff0 from the [locked clap build](../RE-002-node115-clap-usage-link/README.md).
The [compiler section](source-code.bin) matches 1,230 bytes before
relocation. All 1,325 [linked bytes](linked-code.bin) match unmasked.

## Independent placement

* The first growth call references a named alloc specialization
  defined in the textwrap codegen units. Its 88-byte body calls
  a 135-byte finish_grow. Resolve the pair from object fields,
  expected alignment and disjoint allocator users. Two complete
  adjacent pairs match unmasked at 0x143af10 and 0x5cd2c60.
* Independent calls locate the add_arg_ref slot at 0x64e1bc0 and
  another named growth slot at 0x64e1bd0. Only one matching pair
  has a slot in between, at 0x64e1bc8. Neither pair receives
  coverage. The 0x5cd2c60 address can match other compiler names.
* Verify a unique parser.rs Location at line 331 column 17.
  Five local calls follow compiler section runs. Two use unique
  compiler bodies and six use their unique GOT slots. Twelve
  others use 438 disjoint sites in 113 FDEs.
* The [report](linked-comparison.json) retains both growth pairs,
  allocator sites, GOT bounds, alternative slots, other Locations
  and the caller's unwind profile including 72 LSDA bytes.

## Verification

[Replay](rebuild.py) applies 17 GOTPCREL, nine PLT32 and one PC32
field before reading the measured code. All 27 perturbations by
eight and the one-byte shift fail. All 41 alternate substitutions
fail in 93 bytes combined.

```sh
p=research/work-items/RE-002-node115-clap-textwrap-growth-link
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir work/clap-vendor
python3 -B "$p/rebuild.py" --objects work/clap-vendor/target/release/deps
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_rust_vendor_wave5_census_115 -v
```

Both offline builds reproduced the hashes. Separate checks verified
the registry identity against a1b5a7fa6, source and target hashes,
all fields and disjointness. Six Wave 5 tests passed. No captured
executable was run.
