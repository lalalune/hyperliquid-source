# RE-002 · Vector and receiver cleanup from JSON probes

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [Wave 2](../RE-002-node115-thinlto-wave2-census/) and
[Wave 3](../RE-002-node115-thinlto-wave3-census/) probes supply sixty
additional rust-core drop_in_place methods. The [windows](windows.json)
identify every compiler section and measured FDE. The vector probes
instantiate Value or String/Value pairs. The receiver probe uses boxed
RawValue. These are candidate source layouts. All 34 receiver cases
have a second equivalent compiler candidate in the three codegen units.
Actual payload types and ownership of the calling code remain unknown.

## Placement from separate callers

Exclude every measured FDE from placement. Check each of 60 external
callers for its direct call to the measured start and a distinct cleanup
site. Require exactly one helper and slot pair within that caller.

* In 26 vector cases the helper precedes an allocation size check and
  release, or the shift and size calculation before the release. The
  release references the [external allocator slot](../RE-002-node115-thinlto-external-slots-link/).
  A second pattern checks the shift, call and move before the destructor
  and the test, branch, move and multiply after it.
* In 34 receiver cases the helper call precedes a move, locked decrement,
  conditional branch and move. The next RIP-relative operand gives the
  slow-path GOT entry for both sites in the measured cleanup. Check that
  it links to a disjoint FDE. The selected slots are 0x64dfde8,
  0x64e17b0, 0x64ebf98 and 0x64e5b80.

The [comparison](linked-comparison.json) records the caller instructions,
all 20 disjoint helpers and four slow paths without adding witness credit.
The patterns apply to this build. Another 12 vector and 19 receiver
candidates lack the same caller evidence and remain outside this packet.

## Results

Compiler bytes agree on 3,901 bytes. Resolving 120 PLT32 and 154
GOTPCREL fields yields **4,956 of 4,956** with no masks. All CIE and FDE
checks pass along with 1,264 exception-table bytes. Each shifted start
and each single-byte compiler perturbation fails the comparison or
invalidates a relocation. Shifting each binding by eight gives 277
differences in 274 trials. The 3,170 alternate bindings all fail with
10,307 byte differences.

## Offline replay

Use Python 3.14, Capstone 5.0.7, Rust 1.95.0 and the cached inputs
for the three locked projects.

```sh
set -e
p=research/work-items/RE-002-node115-json-vector-receiver-drop-link
d=$(mktemp -d)
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir "$d"
objects="$d/x86_64-unknown-linux-gnu/release/deps"
python3 -B "$p/rebuild.py" --objects "$objects"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) records two retained object roots. Neither
node nor harness was run. Other variants, helper bodies, data placement
and whole-ELF equivalence remain open.
