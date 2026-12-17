# RE-015 #3909 owning duration tree to flat rows

Component constants. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 4fe014d04537681f10189ba1881f1f279af4da56. Independent MIT
demote.rs and sibling collector.rs, Rust sysroot alloc MIT OR Apache-2.0.

## Evidence

Change types: non-ui

Proof of change: duration-removal established the conversion by
observation. The new probe compiles collection of the owning BTreeMap
iterator into a Vec. Follow the probe's tail relocation to select the
specialization, since the included deque probe emits another one.
This recovers a previously unregistered full body used on both entry
(ELF VA 0x3cc8483) and removal (0x3ce7844) below 32 entries.

Length at iterator +64 drives the 48-byte layout bound and initial
allocation. The loop at 0x3dac300 consumes a node and index through
0x39109c0. Key tag 2 exits the loop. Live rows copy the 16-byte key
and 32-byte value into consecutive slots. The comparison includes
the reserve edge at 0x3dac40b and cleanup blocks even though no
successful valid input is claimed to require a second allocation.

## Reproduce

From root with work/ present, Python 3.12.3, Capstone 5.0.7 detail,
binutils 2.42, rustc 1.95.0. Static object emission only. No target,
allocator or probe execution. No Cargo dependencies for demote.rs.

~~~sh
p=research/work-items/RE-015-spot-mark-callers-115/duration-demotion-link
rustfmt --edition 2021 --check "$p/demote.rs"
python3 -B "$p/replay.py" | cmp - "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo test --offline --locked --manifest-path src/node115-spot-mark-codec/Cargo.toml
~~~

## Implementation and comparison

Runtime logs: offline.log records source hashes, commands, caller
slices, FDE boundaries, disassembly, symbols, placements and JSON.

Test results: two clean builds agree on both symbols and references.
Apply S-4-P at compiler PLT32 and GOTPCREL fields using observed
addresses. Check relative slots and unwind PLT separately. No masks.

| ELF VA, exclusive end | bytes | raw differences | fields | placed differences |
|---|---:|---:|---:|---:|
|3dac1e0..3dac4d1|753|54|14|0|
|43bd910..43bd99e|142|12|3|0|

Reject 895 single-byte changes, 17 altered fields and two truncations.

## Results and limitations

Controller proposal for rust-alloc at 0x3dac1e0 only. Preserve
node115-coll-w12-43bd910. All five iterator calls reference the same
compiler definition, but dying_next in this build measures 958 versus
938 target bytes. No alignment or credit for that helper. No gate,
original linker layout, allocator behavior or unwind equivalence
claim. Next isolate the iterator's differing drop and traversal code.
