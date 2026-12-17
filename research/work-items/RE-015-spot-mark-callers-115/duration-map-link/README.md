# RE-015 #3909 stock Rust duration map collector and large-sort binding

Component constants. Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 073eaed4cf437c70a624033d4caa7239c89c38fd. MIT probes with
rustc 1.95.0 sysroot alloc/core (MIT OR Apache-2.0).

## Evidence

Change types: non-ui

Proof of change: duration-btree-collector retained a 417-byte stock
caller with E8 and a 418-byte visibility experiment. Using its unmodified
map.rs in a separate 16-unit rlib with the duration-drift-link cdylib
driver reproduces the 418-byte caller without an IR or visibility edit.
This models the take-and-collect in node115-spot-mark-codec entry.rs.

The duration miss branch above 63 rows calls 0x387e760 at 0x3cc855f.
The collector's large branch for lengths >=21 uses FF15 at 0x387e8ca,
with a GOTPCREL field at +0x16c. ELF RELATIVE slot 0x64e9240 resolves
to 0x36f0d60. Check the complete compiler symbol name on both the
reference and the definition in repeated builds of this configuration.
The callee directly calls 0x3deffc0 at 0x36f0dfd. See duration-drift-link
for a separate two-unit comparison of that descendant.

## Reproduce

From root with work/ present, Python 3.12.3, Capstone 5.0.7 detail,
GNU binutils 2.42. Static only. The allocator ABI is a compile probe.
The temporary Linux cdylib has external sdallocx and must never be loaded.

~~~sh
p=research/work-items/RE-015-spot-mark-callers-115/duration-map-link
python3 -B "$p/check.py" | cmp - "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo test --offline --locked --manifest-path src/node115-spot-mark-codec/Cargo.toml
~~~

## Implementation and comparison

Runtime logs: offline.log includes source hashes, rustc commands,
.eh_frame boundaries, disassembly, symbols, raw and placed bytes and JSON.

Test results: two clean builds per symbol. No masks. Place compiler
PLT32 and GOTPCREL fields using S-4-P at observed destinations.

| ELF VA range | bytes | raw differences | fields | placed differences |
|---|---:|---:|---:|---:|
|387e760..387e902|418|34|9|0|
|36f0d60..36f0e66|262|31|8|0|

Rejected all 680 single-byte flips, 17 shifted destinations and two
truncations. 14 codec tests passed.

## Results and limitations

Controller candidate for rust-alloc at 0x387e760 using this stock
comparison in place of the visibility trial. Preserve node115-coll-w12-36f0d60
without duplicate credit. No gate request. Placement assumes known target
addresses. No assertion of original build settings, allocator internals,
unwind equivalence or a single link matching all descendants. Next test
whether the same compilation can also recover the full 718-byte row
collector at 0x3dcbe40.
