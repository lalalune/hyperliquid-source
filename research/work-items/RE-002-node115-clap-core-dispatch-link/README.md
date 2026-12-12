# RE-002 · clap and core dispatch references

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Apply the [narrow clap build](../RE-002-node115-clap-alloc-roles-link/README.md)
to 28 more [registered sections](windows.json). Use Rust 1.95.0,
clap 2.34.0 with default features disabled, tikv-jemallocator 0.6.0
and ThinLTO. Original source attribution and licenses remain with
[Wave 5](../RE-002-node115-rust-vendor-wave5-census/README.md) and
the source packets listed in the index.

| Dependency | FDEs | Equal before | Equal after |
| --- | ---: | ---: | ---: |
| clap | 15 | 19,077 | 19,819 |
| Rust core | 13 | 4,254 | 4,569 |
| Total | 28 | 23,331 | 24,388 |

Seven of the Rust core rows are Wave 20 IDs covering 1,477 bytes.
The earlier [source sections](source-code.bin) include 27 distinct
hashes. The two 92-byte entries at `0x163b3d0` and `0x165edb0`
use one compiler section at different starts.

## Placement and controls

* [Replay](rebuild.py) examines the local clap region and requires
  a single compiler section per measured window. For these 28 FDEs
  supply only the historical unlinked sections during witness
  selection. For disjoint witnesses, exclude compiler relocation
  fields from initial layout screening. Require a unique compiler
  definition and local placement, at least 16 nonrelocation bytes
  and a complete section when reapplying each witness's references.
* Bind 58 fields to uniquely placed compiler definitions. Bind 232
  fields by a unique destination per symbol and relocation kind across
  1,441 sites in 142 disjoint FDEs. The [report](linked-comparison.json)
  preserves 40 reference groups and their users. No alternate was
  selected by equality of the measured caller.
* The initial negative-control gate stopped at an already exact
  source body with no relocations. Exclude all three such candidates
  at `0x163a4b0`, `0x164b8b0` and `0x1666070`.
* Build all [predictions](linked-code.bin) before unmasked comparisons.
  Apply 178 GOTPCREL, 94 PLT32 and 18 PC32 fields. Perturbing each
  by eight fails in 302 bytes combined. Each one-byte shift fails.
  Check unwind profiles including 692 LSDA bytes.

```sh
p=research/work-items/RE-002-node115-clap-core-dispatch-link
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir work/clap-roles
python3 -B "$p/rebuild.py" --objects work/clap-roles/target/release/deps
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Three saved object directories reproduced all outputs. Separate
checks rebuilt the fields and checked IDs, source and target hashes,
reference groups and witness exclusions. The six Wave 5 tests passed
on this build series. The result excludes other unresolved local
aliases and selector tables. No executable was run for comparison.

## Reproducing the registered subset

The initial Wave 20 comparison stopped at `registered Wave-20 windows
differ from the merge plan`. The fixed packet list lacked seven
clap-related core functions (1,477 bytes) and 107 more independently
placed IndexMap callers (26,237 bytes). Replay now verifies these
specific placements in addition to the preceding ones. The IndexMap
[family](../RE-002-node115-indexmap-drop-family-link/),
[stride](../RE-002-node115-indexmap-stride-link/) and
[parent](../RE-002-node115-indexmap-parent-link/) checks retain the
distinction between caller evidence and unresolved payload bodies.
The original Wave 20 census, priority order and 839 skips are unchanged.
