# RE-002 · JSON map and value cleanup guards

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [Wave 2](../RE-002-node115-thinlto-wave2-census/),
[Wave 3](../RE-002-node115-thinlto-wave3-census/) and
[Wave 5](../RE-002-node115-thinlto-wave5-census/) probes supply
21 core::ptr::drop_in_place methods. Each of the [listed FDEs](windows.json)
has a single candidate in the seven compiler units searched. The compiler
types describe example layouts. The original payload types and ownership
of the invoking code remain open.

## Independent placement

Exclude all 21 intervals from witness reads. Check a distinct incoming
caller for each method. The [external bindings](../RE-002-node115-thinlto-external-slots-link/)
supply allocator, panic and unwind references. The
[comparison](linked-comparison.json) retains the direct transfers,
independent placements, controls and all 47 witness hashes.

| Bytes | Count | Probe | Placement from other functions |
| ---: | ---: | --- | --- |
| 171 | 5 | BTreeMap IntoIter DropGuard | Two calls to a 938-byte iterator surround one payload call before the guard. |
| 56 | 6 | Nested Option of a string/value pair | The payload helper call is 11 bytes before the incoming transfer. |
| 81 | 3 | MapDeserializer | The caller invokes a 220-byte method twice and another helper three times. |
| 134 | 1 | SerializeMap | The two preceding direct calls reach 273-byte and 205-byte methods. |
| 240 | 1 | Vector of buckets | A 537-byte cleanup calls back at offset 394. |
| 194 | 1 | IndexMap bucket | A 300-byte cleanup calls back twice and reaches a second 650-byte method with three more calls. |
| 92 | 4 | Vector of values | Choose the nearer of two independently placed helpers. |

For the 194-byte bucket, follow the second caller to a 192-byte cleanup
that uses a 273-byte helper twice. The earlier
[411-byte slice cleanup](../RE-002-node115-json-recursive-cleanups-link/)
uses the same helper three times. Pin and recheck its full linked bytes.

For the four 92-byte vectors, the 1,417-byte caller uses one 164-byte
cleanup three times. That cleanup and the caller's 459-byte child share
a 103-byte helper. A separate 337-byte caller uses a 909-byte helper
directly before the incoming call. The locality rule chooses the
uniquely nearest of the 164- and 909-byte candidates. It depends on
this build's layout. Both alternatives are tested.

## Results

The raw compiler bodies match on 2,091 bytes. Resolving 50 PLT32 and
31 GOTPCREL fields gives **2,370 of 2,370** without masks.
Every CIE and FDE matches and ten methods have matching LSDA records
totalling 196 bytes. Each shifted start and compiler byte perturbation
fails the comparison or invalidates a relocation. Shifting each binding
by eight gives 84 differences in 81 trials. All 1,331 alternative
bindings fail with 4,872 differing bytes.

## Offline replay

Use Python 3.14, Capstone 5.0.7, Rust 1.95.0 and five cached locks.

```sh
set -e
p=research/work-items/RE-002-node115-json-map-value-guards-link
d=$(mktemp -d)
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir "$d"
objects="$d/x86_64-unknown-linux-gnu/release/deps"
python3 -B "$p/rebuild.py" --objects "$objects"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) records two retained compiler roots. Neither
node nor harness was executed. Remaining variants, other helper bodies,
data identity and whole-ELF equivalence remain open.
