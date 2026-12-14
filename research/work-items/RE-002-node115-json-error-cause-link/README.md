# RE-002 · Error vtable for serde_json::Error

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [probe](probe.rs) coerces a borrowed serde_json::Error into a core
Error trait object. Rust 1.95.0 ThinLTO on the locked
[Wave 5 serde HTTP](../RE-002-node115-thinlto-wave5-census/w5_serde_http/)
rlib emits an 88-byte table. Section 6 is core::error::Error::description
and section 8 is core::error::Error::cause. The latter inlines the same
53-byte implementation seen in the earlier [source method](../RE-002-node115-json-variant-debug-link/).
The vtable distinguishes the two roles.

| Table | +64 description | +72 cause | Description string |
| --- | --- | --- | --- |
| 0x63f9498 | 0x14c5750 | 0x15ae3f0 | 0x4649a2 |
| 0x6484b70 | 0x4234530 | 0x46ef3e0 | 0x7c95c9 |
| 0x649df40 | 0x4e62430 | 0x4f36330 | 0x918834 |

## Independent placement

Exclude the six [measured FDEs](windows.json). Read the probe's table
through the exported function relocation. Confirm the compiler's
reference to Debug at +24, Display at +32 and source at +48. Three
target tables share these three already known methods and the 8-byte
size and alignment. Check the secondary Display table and destructor
relationship at each site. In each table +64 and +72 identify the new
methods. The preceding 16-byte-aligned description copy supplies the
literal address. Require its entire linked method and all 40 literal
bytes to match before measuring the six bodies.

## Results and remaining differences

The two original rlib archives differ in SHA-256. Both fresh probes
produce the same complete object, SHA-256
`8652ea78f923bc0b8767857382950fdc5edb64e68fd50874d1a801166876afb7`.
Before placement 186 of 198 bytes agree, including all 159 cause bytes.
Resolving three PC32 fields gives **198 of 198** with no masks.
All six CIE and FDE checks pass. These methods have no LSDA.
All shifted starts and all 198 compiler byte perturbations fail the
comparison or invalidate a relocation. Moving each binding by eight
produces four differences across three tests. All 90 alternative
string addresses fail with 288 differences.

At +80 the three one-byte provide methods match but remain uncredited.
At +56 the TypeId objects differ at every byte. The compiler emitted
`7cc5dc65b0fc38efecc721121139ecf4` while the target's shared constant
at 0x4511d0 is `df4cfa9f6e6571712a4d52ea7e4c7181`. These methods and
the type identity remain open. The [comparison](linked-comparison.json)
preserves the controls. Other vtables, archive equality and whole-ELF
equivalence remain open.

## Offline replay

Use Python 3.14, Capstone 5.0.7, Rust 1.95.0 and the cached Wave 5 lock.
Both object modes need the original Cargo target structure, including
the host proc macros. The verifier compiles the local probe in a fresh
temporary directory on every run.

```sh
set -e
p=research/work-items/RE-002-node115-json-error-cause-link
d=$(mktemp -d)
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir "$d"
objects="$d/x86_64-unknown-linux-gnu/release/deps"
python3 -B "$p/rebuild.py" --objects "$objects"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) records two independent Cargo object
roots. Neither node nor compiled probe was executed.
