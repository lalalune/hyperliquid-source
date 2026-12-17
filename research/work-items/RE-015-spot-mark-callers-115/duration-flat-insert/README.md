# RE-015 #3909 duration entry insertion into a flat ring

Component constants. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base fce9f91c7e1c2e364a0d7f9bfc61334400cebed1. MIT flat.rs includes the
sibling duration-collector key and compile-only allocator. The Rust
sysroot alloc implementation is MIT OR Apache-2.0.

## Evidence

Change types: non-ui

Proof of change: resolve all six outstanding fields of
node115-w20-sysroot-mono-4548aa0 including the panic path. In the
duration-entry resolver tag 2 reaches the call at ELF VA 0x3f15cb9.
The deque insertion checks the index, grows if full, and calls the
same wrap_copy for either shift direction. Its grow slot 0x64eaca8
and the nested grow_one slot 0x64e68f8 have RELATIVE addends matching
the compared definitions. Check exact emitted symbol names for these
edges and both direct wrap_copy references. The panic_fmt path uses
19 bytes at 0x7d3dad and Location at 0x648f368 pointing to a 94-byte
vec_deque/mod.rs path, line 2431 column 9.

## Reproduce

From root with work/ present. Python 3.12.3, Capstone 5.0.7 detail,
binutils 2.42 and stock rustc 1.95.0. Static objects only, no Cargo
graph for the probe. No target or probe execution.

~~~sh
p=research/work-items/RE-015-spot-mark-callers-115/duration-flat-insert
rustfmt --edition 2021 --check "$p/flat.rs"
python3 -B "$p/check.py" | cmp - "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo test --offline --locked --manifest-path src/node115-spot-mark-codec/Cargo.toml
~~~

## Implementation and comparison

Runtime logs: offline.log includes build flags, source hashes, caller,
FDE bounds, instructions, raw and placed code, references and JSON.

Test results: two fresh builds agree. No masks. Use S-4-P for the
compiler fields and separately validate dynamic imports and data.

| ELF VA, exclusive end | bytes | raw differences | fields | placed differences |
|---|---:|---:|---:|---:|
|4548aa0..4548ba5|261|22|6|0|
|457b890..457bb86|758|36|9|0|
|455d980..455da24|164|12|3|0|
|43bc3d0..43bc434|100|6|2|0|

Reject all 1283 single-byte flips, 20 altered fields and four truncations.

## Results and limitations

Controller candidate for complete rust-alloc placement at 0x4548aa0.
Preserve the three existing matching descendants without double credit.
No gate request. Addresses are placement inputs. Opaque 32-byte values
model layout only. No original build, unwind or external behavior claim.
Next compare finish_grow at 0x43bd550 and identify its allocator calls.
