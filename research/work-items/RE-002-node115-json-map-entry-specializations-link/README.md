# RE-002 · Further map-entry specializations

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Rebuild 110 SerializeMap::serialize_entry methods with the
[Wave 20 B](../RE-005-node115-wave20-serde-json-b-census/) probe.
The [windows](windows.json) retain 109 B IDs and one earlier
[Wave 20 A](../RE-005-node115-wave20-serde-json-a-census/) ID.
Recheck all 111 prior compiler records and field geometries.
The 26 compiler sections include several equivalent shapes.
Payload types and original generic parameters remain unknown.

## Disjoint evidence

Recheck six [string writers](../RE-002-node115-json-string-writers-link/)
and four [map key writers](../RE-002-node115-json-compound-writers-link/)
against the target. Each applicable string writer is within 256 KiB
and each key writer within one MiB. Use their reserve calls to group
the specializations. Check the panic literal, slot and ser.rs positions
in the same key writers and additional uncredited functions at
0x2ebb830 and 0x4777cc0. Verify 99 separate callers for the measured
starts.

* Check line 641 column 42 for the message and the adjacent line 664
  record against the compiler section. For the overflow positions at
  lines 1979 and 1989, find the nearest preceding record with the
  same path and line and column values. Retain all preceding candidates
  in the [comparison](linked-comparison.json).
* Reuse the [verified external slots](../RE-002-node115-thinlto-external-slots-link/)
  for memcpy and both overflow functions.
* The 322-byte specialization has two independently linked writers.
  The other 109 methods use whole-body payload selection. The
  21 methods of 648 bytes repeat the same compiler payload symbol.
  Apply a single candidate to both references in those methods.

Enumerate 70,546 separate FDEs from 192 to 12,288 bytes. Select
9,366 candidates with direct calls or jumps to the applicable reserve.
For 204- and 219-byte adapters and dispatchers of at least 8 KiB,
allow one extra transfer to a function in the direct set. This
adds 128 candidates. Freeze the pools and bindings before comparing
any measured code. Of the 109 unique survivors, 107 have a direct
reserve reference and two have an intervening function.

Each byte of `mismatches_hex` records the number of unequal bytes
for the corresponding candidate in the sorted pool. The 322-byte
specialization has one deterministic comparison. The 296,714
losing candidates give 1,093,310 differences. No payload or other
witness receives additional credit.

## Results and controls

Compiler bodies agree on 64,920 bytes. Resolving 880 PLT32, 304 PC32
and 278 GOTPCREL fields yields **70,200 of 70,200** with no masks.
All CIE and FDE checks pass. None has an attached LSDA.
Shifting each binding by eight gives 1,524 differences.
All 111,602 alternate single bindings fail with 410,911 differences.
Every shifted start and single-byte compiler perturbation fails
comparison or invalidates a relocation.

## Offline replay

Use Python 3.14, Capstone 5.0.7, Rust 1.95.0 and cached inputs
for the Wave 20 B harness.

```sh
set -e
p=research/work-items/RE-002-node115-json-map-entry-specializations-link
d=$(mktemp -d)
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir "$d"
objects="$d/x86_64-unknown-linux-gnu/release/deps"
python3 -B "$p/rebuild.py" --objects "$objects"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) records two retained Wave 20 B compiler
roots. Neither node nor harness ran. Other serializers, helper
bodies, data placement and whole-ELF equivalence remain open.
