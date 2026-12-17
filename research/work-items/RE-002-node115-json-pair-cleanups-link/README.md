# RE-002 · Pair cleanup from JSON probes

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [Wave 5](../RE-002-node115-thinlto-wave5-census/) serde HTTP
probe supplies a 40-byte rust-core drop_in_place method for an
IndexMap bucket. Two other sections in three compiler units have
the same bytes and relocation geometry, with different symbol
records. One instantiates a tuple. All probes contain String and
Value. The [windows](windows.json) identify compiler sections and
FDEs. Concrete types and caller ownership remain unknown.

## Independent candidates and whole-body selection

The wrapper conditionally releases the leading allocation and
transfers control to a cleanup for the field at offset 24.
The sized deallocation slot comes from the
[external bindings](../RE-002-node115-thinlto-external-slots-link/).
The second cleanup has 54 distinct target addresses across 56 starts.

The [comparison](linked-comparison.json) records 390 calls, one
RIP-relative LEA and one relative relocation to these starts.
Exclude all 56 measured bodies from candidate collection. For
each start, take the union of three sets.

* Collect every other direct call or tail jump to a disjoint FDE
  from its recorded callers. The selected helper occurs in this
  set for 45 starts.
* Search 1,170 FDEs of six specified lengths for the allocator
  slot and a separate transfer to a disjoint FDE. Accept the final
  transfer following a return or one of the three instruction
  sequences in the [script](rebuild.py). The 85 sites give 76
  candidate helpers. This covers ten additional starts and
  corroborates three of the first 45.
* Verify all nine 144-byte [timing-table cleanup records](../RE-002-node115-hashbrown-timing-growth-link/).
  The helper at 0x154f4c0 supplies the final case at 0x154e970.
  This is also evidence for the range of possible concrete types.

Freeze all linked candidates before reading measured code. Select
the unique full-body survivor per start and retain every mismatch
count. The 5,987 alternatives give 21,915 differences. The search
is bounded and the selections depend on whole-body comparison.

## Results and controls

Compiler bodies agree on 1,848 bytes. Resolving 56 GOTPCREL and
56 PLT32 fields yields **2,240 of 2,240** with no masks. Every
CIE and FDE check passes. The methods have no attached LSDA.
Moving individual bindings by eight yields 113 differences in
112 trials. All 3,024 single-binding substitutions fail with 11,186
differences. Every shifted start and single-byte source corruption
fails comparison or invalidates a relocation. No helper or other
witness receives credit.

## Offline replay

Use Python 3.14, Capstone 5.0.7, Rust 1.95.0 and cached inputs for
the locked Wave 5 probe.

```sh
set -e
p=research/work-items/RE-002-node115-json-pair-cleanups-link
d=$(mktemp -d)
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir "$d"
objects="$d/x86_64-unknown-linux-gnu/release/deps"
python3 -B "$p/rebuild.py" --objects "$objects"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) records two retained compiler roots.
Neither node nor harness ran. Other methods, data placement and
whole-ELF equivalence remain open.

The [additional replay](../RE-002-node115-json-expected-literals-link/promotion-replay.log) reproduced a failure with the same
Rust toolchain and a different Cargo cache path. Private ThinLTO names
changed. The comparator permits only a one-to-one renaming of terminal
decimal promotion IDs on Rust symbols and anonymous constants. It checks
all other report bytes and both code files exactly. The log shows each
renaming and the SHA-256 of each raw rebuilt report. Use `--output-dir`
to retain that report. Run `python3 -B tests/test_json_thinlto_promotions_115.py -v`
for the corruption controls.
