# RE-002 · clap error construction and UTF-8 iterator

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Rebuild the [two Wave 2 windows](windows.json) at 0x165b410 and
0x1674d30 from clap 2.34.0 with default features and rustc 1.95.0.
The [compiler bytes](source-code.bin) match 717 bytes before linking.
All 805 [linked bytes](linked-code.bin) match unmasked.

[Replay](rebuild.py) combines the existing sv1 touch_clap and w2a
deep clap exercises in an isolated, [locked](default.lock) Cargo
build using their release profile and tikv-jemallocator. It remaps
the clap source directory to the embedded vendor path. This models
two compiler outputs only. The original Cargo graph is unknown.

## Independent placement

* Require the archived source bytes and complete unwind extents.
  Match a 503-byte core from_utf8 section to one disjoint .text
  FDE and one GOT slot. Distinguish four identical error messages
  by the two following clap constants. Match the parser.rs
  location through the path relocation and its full 16-byte tail.
* Two copies of USAGE exist. Require a contiguous run of eight
  compiler literals and corroborate the leading error and help
  pointers in other FDEs. The full 99-byte subcommand template
  and a local Display method have unique placements.
* Sixteen fields use 346 disjoint sites in 64 FDEs. The
  [report](linked-comparison.json) retains those witnesses,
  alternative literal addresses and 52 LSDA bytes. The measured
  methods supply no operands to these predictions.

## Verification

Twelve GOTPCREL, eight PC32 and two PLT32 fields reproduce both
bodies. All 22 individual eight-byte perturbations and both
one-byte shifts fail. The four alternate literals fail with ten
byte differences combined.

```sh
p=research/work-items/RE-002-node115-clap-default-errors-link
CARGO_BUILD_JOBS=1 python3 -B "$p/rebuild.py" --build-dir work/clap-default
python3 -B "$p/rebuild.py" --objects work/clap-default/target/release/deps
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_thinlto_wave2_census_115 -v
```

Both offline builds reproduced the three hashes. Separate checks
verified the registry identities against a1b5a7fa6, the source
and target hashes, fields and disjointness. Four Wave 2 tests
passed. No captured executable was run.
