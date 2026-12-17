# RE-002 · Map-entry serializer payloads from JSON probes

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Recover 184 SerializeMap::serialize_entry methods using the
[Wave 20 B](../RE-005-node115-wave20-serde-json-b-census/) compiler
probe. The [windows](windows.json) retain all 94 B and 90 earlier
[Wave 20 A](../RE-005-node115-wave20-serde-json-a-census/) IDs.
Recheck all 274 prior compiler slices and field geometries.
The two compiler sections provide 150 bodies of 384 bytes and
34 bodies of 151 bytes. Each has 1,809 matching shapes in the compiler
unit. Preserve the aliases and avoid inferring concrete payload types.

## Linked writer evidence

Check the [string writers](../RE-002-node115-json-string-writers-link/)
and [map key writers](../RE-002-node115-json-compound-writers-link/)
against the target. Each 384-byte method has one linked string writer
within 256 KiB. Each 151-byte method has one linked key writer within
one MiB. Their calls identify the corresponding reserve function.
Each measured start has a direct incoming reference, with 162 distinct
caller functions.

The four key writers give the unreachable-message literal, source
location and panic slot. The remaining two reserve families use
uncredited functions at 0x2ebb830 and 0x4777cc0. Check at least four
calls to the corresponding reserve in each. The compiler's 40-byte
literal and ser.rs line 641 column 42 agree in all families.
The 151-byte methods use the adjacent line 664 record at column 42.
Verify its source path and position separately.

## Whole-body payload selection

Exclude all measured intervals. Scan 70,506 FDEs between 192
and 12,288 bytes. Check direct calls and jumps to the corresponding
reserve at decoded instruction boundaries. For 204- and 219-byte
adapters and dispatchers at least 8 KiB long, also test one intervening
call or jump to a function in the direct set. The search finds 9,326
direct and 128 additional candidates across the six reserve families.

Freeze all placements and payload pools before comparing any measured
code. The [comparison](linked-comparison.json) retains every candidate
FDE with its references. Each byte of `mismatches_hex` counts unequal
bytes in the fully linked body for the corresponding candidate in
the sorted pool. The sole surviving payload for each start comes
from the direct set in 174 cases and an extra call or jump in ten.
The 470,216 rejected alternatives give 1,557,437 differences.
The search bounds are specific to this probe. Payloads, including
previously registered first-party serializer functions, receive
no additional credit.

## Results and controls

Compiler bodies agree on 57,404 bytes. Resolving 1,002 PLT32, 368 PC32
and 184 GOTPCREL fields yields **62,734 of 62,734** with no masks.
All CIE and FDE comparisons pass. No method has an attached LSDA.
Moving each binding by eight gives 1,600 differences. All 199,438
alternative single bindings fail with 730,887 differences.
Each shifted start and single-byte compiler perturbation fails
comparison or invalidates a relocation.

## Offline replay

Use Python 3.14, Capstone 5.0.7, Rust 1.95.0 and cached inputs
for the Wave 20 B harness.

```sh
set -e
p=research/work-items/RE-002-node115-json-map-entry-payloads-link
d=$(mktemp -d)
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir "$d"
objects="$d/x86_64-unknown-linux-gnu/release/deps"
python3 -B "$p/rebuild.py" --objects "$objects"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) records two retained Wave 20 B compiler
roots. Neither node nor harness ran. Other methods, payload bodies,
data placement and whole-ELF equivalence remain open.
