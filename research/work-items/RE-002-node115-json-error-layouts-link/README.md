# RE-002 · JSON error cleanup layouts

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

[Wave 2 B](../RE-002-node115-thinlto-wave2-census/w2b/) and
[Wave 20 A](../RE-005-node115-wave20-serde-json-a-census/) supply
23 complete Rust core::ptr::drop_in_place methods. The [windows](windows.json)
list the FDEs and compiler sections. The symbols identify representative
types and layouts. Three bodies have one candidate, twelve have two,
two have three and six have four across the measured codegen units.
The original payload types remain unknown.

## Independent placement

Exclude all 23 measured intervals. Use the [external slots](../RE-002-node115-thinlto-external-slots-link/)
for allocator and unwind references. Separately link three compiler
ErrorCode destructor sections against every other 242-byte FDE.
Section 1016 in Wave 2 B unit 09, section 7898 in Wave 20 A binary
unit 00 and section 12396 in its library unit 00 all give the same six
exact matches. Choose the uniquely nearest match for each measured
method and retain the next candidate. This locality rule depends on
the observed layout.

Twenty-two methods from 0x1d97d60 through 0x1dacb60 use 0x1daeb80.
The remaining 97-byte method at 0x525ba40 uses 0x525c020. Both
ErrorCode witnesses remain uncredited here. The separate sequence
deserializer placement used 0x525ba40 as a witness. This packet
rebuilds it solely from its compiler section and the shared ErrorCode
and external references.

## Results

Compiler bytes agree directly on 1,933 bytes. Applying 46 PLT32 and
53 GOTPCREL bindings yields **2,294 of 2,294** without masks. All
CIE and FDE checks and 284 bytes of exception tables agree. Every
one-byte start shift and single-byte source perturbation fails the
comparison or invalidates a relocation. Shifting each binding by
eight gives 102 byte differences in 99 trials. All 276 alternate
bindings fail with 1,102 differing bytes. The [comparison](linked-comparison.json)
records the witnesses, placements and controls.

## Offline replay

Use Python 3.14, Capstone 5.0.7 and Rust 1.95.0 with both locks cached.

```sh
set -e
p=research/work-items/RE-002-node115-json-error-layouts-link
d=$(mktemp -d)
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir "$d"
objects="$d/x86_64-unknown-linux-gnu/release/deps"
python3 -B "$p/rebuild.py" --objects "$objects" --sja "$objects"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) records both paired object roots. Neither
harness nor node was executed. Other methods, data layout and whole-ELF
equivalence remain open.
