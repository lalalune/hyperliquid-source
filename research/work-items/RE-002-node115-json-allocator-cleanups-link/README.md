# RE-002 · Allocator-only cleanups from JSON probes

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [Wave 5](../RE-002-node115-thinlto-wave5-census/) serde HTTP
probe supplies three rust-core drop_in_place shapes. The [windows](windows.json)
identify each compiler section and measured FDE.

| Compiler probe | Bytes | FDEs | Equivalent sections in three compiler units |
| --- | ---: | ---: | ---: |
| StrRead deserializer | 21 | 94 | 7 |
| MapAccess path adapter | 26 | 18 | 3 |
| Deserializer path adapter | 36 | 2 | 2 |

All equivalent compiler sections have the same bytes and relocation.
The source symbols describe probes. Actual concrete types and ownership
of their callers remain unknown.

## Placement and incoming edges

Resolve the sole GOTPCREL reference from the
[external slot packet](../RE-002-node115-thinlto-external-slots-link/).
The sized deallocation slot 0x64df4a0 resolves to a separate FDE.
Its displacement starts at offset 16, 21 or 31 in the three shapes.
No measured code enters the placement calculation.

Every start has an independent incoming reference. The
[comparison](linked-comparison.json) records three direct calls,
two RIP-relative LEA sites and 180 relative relocation sites.
The two qwords following those sites have a second word of eight
and a first word ranging from 24 to 88. The variation reinforces
the uncertainty about concrete types. No witness or data bytes
receive credit.

## Results and controls

Compiler bodies agree on 2,072 bytes. Resolving 114 references yields
**2,514 of 2,514** with no masks. All CIE and FDE checks pass. These
methods have no attached LSDA. Shifting each binding by eight gives
117 differences. Replacing the sized deallocation slot with the
malloc slot fails all 114 trials with 129 differences. Each shifted
start and single-byte compiler corruption fails comparison or
invalidates the relocation.

## Offline replay

Use Python 3.14, Capstone 5.0.7, Rust 1.95.0 and cached inputs for
the locked Wave 5 probe.

```sh
set -e
p=research/work-items/RE-002-node115-json-allocator-cleanups-link
d=$(mktemp -d)
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir "$d"
objects="$d/x86_64-unknown-linux-gnu/release/deps"
python3 -B "$p/rebuild.py" --objects "$objects"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) records two retained compiler roots.
Neither node nor harness ran. Other functions, allocator code, data
placement and whole-ELF equivalence remain open.
