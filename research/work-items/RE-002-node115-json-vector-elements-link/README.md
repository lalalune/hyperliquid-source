# RE-002 · Vector element cleanup calls

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Identify 25 additional 172-byte Rust vector cleanup FDEs. The
[Wave 3](../RE-002-node115-thinlto-wave3-census/) w3_revm41 unit 07
section 124 supplies 18 compiler inputs. Its candidate type is a
vector of indexmap buckets containing a String and JSON Value.
[Wave 20 A](../RE-005-node115-wave20-serde-json-a-census/) library
unit 00 section 12905 supplies seven more inputs using a vector of
JSON Values. There are seven distinct element cleanups in this sample.
The [windows](windows.json) assign only rust-core credit. The original
element types and callers' source identities remain open.

## Independent placement

Exclude every measured interval before selecting references. The
[comparison](linked-comparison.json) preserves 23 disjoint callers
and their direct call and jump targets at other FDE starts. For each
caller remove all measured vectors before counting repeated targets.

| Vector count | How the element cleanup is selected |
| ---: | --- |
| 15 | The only remaining direct target used at least twice in its caller. This gives six distinct addresses. |
| 9 | Exactly one repeated target also occurs among those six addresses. |
| 1 | At 0x17061f0 the most frequently repeated remaining target occurs five times. It is a 445-byte helper with a call to a 60-byte method at offset 349, just like both other selected 445-byte helpers. |

Use the chosen element for both direct cleanup references at field
offsets 46 and 126. The method depends on repeated calls in the selected
witnesses. No placement is claimed for six other 172-byte candidates
without this support. Use [external slots](../RE-002-node115-thinlto-external-slots-link/)
for deallocation, unwind resume and cleanup panic. None of the 33
witness FDEs receives credit.

## Results

The two input forms initially agree on 3,716 bytes across all copies.
Resolving 75 PLT32 and 75 GOTPCREL fields gives **4,300 of 4,300**
unmasked. Each linked CIE and FDE agrees, along with 700 bytes of
exception tables. Each one-byte start shift and per-byte perturbation
fails comparison or invalidates a field. Moving each binding by eight
produces 156 differences in 150 tests. All 1,425 alternate bindings
fail with 4,992 byte differences.

## Offline replay

Use Rust 1.95.0, Python 3.14 and Capstone 5.0.7 with cached locks
and the OpenSSL headers from the external slots recipe.

```sh
set -e
p=research/work-items/RE-002-node115-json-vector-elements-link
d=$(mktemp -d)
export OPENSSL_DIR="$PWD/work/w4/openssl59/usr" CARGO_BUILD_JOBS=2
python3 -B "$p/rebuild.py" --build-dir "$d"
objects="$d/x86_64-unknown-linux-gnu/release/deps"
python3 -B "$p/rebuild.py" --objects "$objects" --sja "$objects"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) records two separate pairs of compiler
outputs. No probe or captured binary was executed. Other Rust code,
data placement and whole-ELF equivalence remain open.
