# RE-002 · MessagePack Result drops from JSON probes

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [Wave 3 matrix](../RE-002-node115-thinlto-wave3-census/w3_matrix/)
and [Wave 5 serde HTTP](../RE-002-node115-thinlto-wave5-census/w5_serde_http/)
probes recover 27 rust-core drop_in_place methods. [Compiler sections
and starts](windows.json) identify every comparison. The probe Result
types pair a JSON value or map with rmp_serde::decode::Error. Forty
compiler candidates share the 71-byte body in these two units. Each
73-byte match has one candidate. The successful payload type and
concrete caller identities remain open.

| Measured interval of starts | FDEs | I/O cleanup |
| --- | ---: | --- |
| 0x14a7ed0 through 0x14a8840 | 4 | 0x14a88b0 |
| 0x187d4e0 through 0x188fb70 | 11 | 0x189e140 |
| 0x4852230 through 0x4864380 | 12 | 0x48722a0 |

## Independent placement

Exclude all 27 measured FDEs. Use the [external bindings](../RE-002-node115-thinlto-external-slots-link/)
and link two 206-byte I/O destructor sections against all other FDEs of
that size. Both yield the same 77 full candidates. Select the uniquely
nearest one for each measured method. This depends on locality.

Scan aligned dwords across .rodata. The compiler supplies seven PC32
entries, each referencing the corresponding method section. At each
candidate table address compute every displacement from the function
start, compiler addend and slot address. Require one unique full table
and verify all destinations lie inside the measured FDE. The
[comparison](linked-comparison.json) retains all 189 linked entries.
The 756 table bytes receive no extra function credit.

For each method verify a separate incoming caller and inspect its other
direct transfers. Require two moves and a LEA before the cleanup site.
A jump and two zero-extending moves followed by a test, or a jump and
two moves followed by a compare, identify the next block. Require three
or more references to the chosen destination in that caller. This
leaves one candidate in each caller. At 0x14b3770 this rejects a single
reference to 0x15190a0 and selects five references to 0x1542490.
The 27 callers, 18 payload helpers and three selected I/O helpers are
outside the measured set.

## Results

Compiler bodies agree on 1,558 bytes before placement. Resolving
54 PLT32, 27 PC32 and 27 GOTPCREL fields gives **1,923 of 1,923**
without masks. Every CIE and FDE comparison passes. These methods
have no LSDA. Each one-byte start shift and compiler byte perturbation
fails the comparison or invalidates a relocation. Moving each binding
by eight gives 111 differing bytes across 108 trials. All 5,832 alternate
bindings fail with 21,256 differences.

## Offline replay

Use Python 3.14, Capstone 5.0.7 and Rust 1.95.0 with both locks cached.

```sh
set -e
p=research/work-items/RE-002-node115-json-rmp-result-drops-link
d=$(mktemp -d)
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir "$d"
objects="$d/x86_64-unknown-linux-gnu/release/deps"
python3 -B "$p/rebuild.py" --objects "$objects"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) records two retained compiler roots. Neither
node nor harness was executed. Other methods, helper implementations,
full data placement and whole-ELF equivalence remain open.
