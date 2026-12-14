# RE-002 · Signed and unsigned JSON integer writers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [JSON Value map entry](../RE-002-node115-json-map-entries-link/)
has a separate Value writer whose two numeric calls at offsets 223
and 1,039 reach 474- and 434-byte FDEs. Reproduce these functions
and nine more copies using [two Rust wrappers](probe.rs) around
serde_json::to_writer. The [manifest](probe.toml) and [lock](probe.lock)
use serde_json 1.0.154 and itoa 1.0.11. These are test specializations.
The source wrapper symbols describe this probe. They do not establish
the names of the original functions. Upstream licenses remain in effect.

The vector precedes the input in both wrappers. A preliminary build
with conventional Serialize::serialize argument order left eight
and nine non-operand byte differences in the respective signed and
unsigned candidates. The final compiler output preserves both operand
geometry and register assignment.

## Evidence

Exclude all [11 candidate intervals](windows.json) before reading
witnesses. The [report](linked-comparison.json) preserves 15 disjoint
functions used to place the operands.

* Verify the full [signed itoa helper](../RE-002-node115-itoa-link/)
  independently against its linked bytes. It identifies the two panic
  slots. Verify memcpy from the dynamic symbol relocation. Retain all
  [34 reserve copies](../RE-002-node115-sort-reverse-link/) as alternatives.
* Identify the 34 complete compiler decimal tables and all 28
  vendored itoa source Locations at 224:1. Check the registry source
  path suffix separately. Source path identities remain different.
* Decode ten nearby groups of functions from their FDE starts.
  The nearest group within 16 KiB supplies a unique direct reserve
  target and the RIP-relative addresses that select a decimal table
  and Location. Require the nearest table within 6 KiB and Location
  within 2 KiB. This is a placement hypothesis for the observed image.
  Record the exact instruction offsets and addresses.
* For `0x51325f0`, the two data anchors come from separate functions.
  For `0x4504e20`, the adjacent Location references identify the
  itoa record. Select the preceding short non-path string descriptor
  within 512 bytes as the independent read-only data anchor.
  The unsigned candidate at `0x2f1cb90` was an external witness in
  the string-adapter study. Reconstruct it here from `0x2f1c7c0`.

## Results

Four 474-byte signed and seven 434-byte unsigned FDEs match in
full. The compiler inputs match 4,545 bytes before placement. All
**4,934 of 4,934 bytes** match after applying 55 PC32, 33 GOTPCREL
and 11 PLT32 operands with zero masks. CIEs and unwind programs
agree separately. None has an LSDA. One-byte shifts fail for every
body. Corrupting one bit at each compiler offset fails or invalidates
an operand. Moving each destination by eight yields 102 differences
in 99 trials. All 3,784 alternative assignments fail with 13,343
differences.

## Offline replay

Use Rust 1.95.0, Python 3.14 and Capstone 5.0.7 with an offline
Cargo cache for the packages in probe.lock.

```sh
set -e
p=research/work-items/RE-002-node115-json-vec-integers-link
out=$(mktemp -d)
CARGO_BUILD_JOBS=3 python3 -B "$p/rebuild.py" --build-dir "$out"
python3 -B "$p/rebuild.py" --objects "$out/x86_64-unknown-linux-gnu/release/deps"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) covers separate build roots.
Neither probe nor node was executed. Other specializations, exact
source paths, dynamic libraries and whole-ELF identity remain open.
