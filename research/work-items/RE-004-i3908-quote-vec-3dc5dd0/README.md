# RE-004 #3908 · Intermediate quote token vector at 0x3dc5dd0

Node #115, Linux x86-64, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `e558ef9e57044b574eaedf34351c5647cdc0fb97`. Addresses are ELF VAs.

The [set collector study](../RE-001-i3917-bridge-selection-sets/README.md)
left the vector at `[0x3dc5dd0, 0x3dc5f1c)` open. The registered set
builder at `0x451eae0` calls it at `0x451eb07`. This is the sole caller
in the [alloc inventory](../RE-002-node115-alloc-reference-inventory/inventory.tsv).
The emitted Rust body matches the inventory's raw prefix `add3f56393`.
The new window keeps the caller's assets component and rust-alloc dependency.

## Separating the search from collection

The [probe](probe.rs) adapts
[token_set](../RE-001-i3917-bridge-selection-sets/probe/pairl/src/lib.rs)
into an iterator and an out-of-line range search using find_map. The
iterator holds two borrowed parameters followed by a range at offset
16. Both search calls return a flag and a machine word. The collector
checks the low bit of al before taking the index in rdx. The first
successful call allocates 32 bytes for four indices. The second call
uses the 32-byte iterator copy on the stack. Growth passes alignment 8
and element size 8 to reserve.

The search model uses the 32-byte spot stride and 344-byte token
stride with name at offset 48 from the
[registered asset lookup](../RE-004-i3908-b2-asset-lookups/harness/l1/src/spot_meta.rs).
The [driver](check.py) checks the caller, search and reserve by node
FDE extent and body hash. The probe's search has 326 bytes against 257
at `0x37c18f0`, and its reserve has 153 bytes against 142 at
`0x43bd910`. These are observed bindings. Only the intermediate vector
is claimed. The iterator expression, search implementation and build
settings are reproducer choices.

## Static evidence and controls

[records.json](records.json) includes raw object bodies, source hashes,
relocations, helper sizes and unwind records. The complete 332-byte Rust
function and target FDE at `0x126d2a4` agree on CIE, CFA program,
personality and three LSDA entries at `0x30d784`.

| Stage | Equal bytes |
|---|---:|
| Raw Rust object | 305 / 332 |
| Outside seven four-byte RELA fields | 304 / 304 |
| [Placed collector](placed.bin), without masking | 332 / 332 |

The driver checks four PLT32 and three GOTPCREL fields by symbol role,
kind, offset and addend. It checks the contents of the GOT slots.
Only these fields are written, each using destination plus addend minus
field VA. [offline.log](offline.log) gives all observed bindings.
Placement does not predict final link addresses.

A temporary copy of the
[allocator model](../RE-002-i11390-sysroot-dec25-w1/harness/jem_shim.rs)
declares the malloc result as a machine word and casts it to a pointer
inside the shim. This is a compile-only ABI model. Changing one build
choice at a time gives the following effects.

| Change | Length | Observation |
|---|---:|---|
| Restore pointer-returning malloc | 332 | 8 literal bytes differ |
| Restore LLVM machine sinking | 332 | 16 literal bytes differ |
| Restore default loop rotation limit | 339 | 8 relocations |

The first two controls retain all seven fields and the full unwind
record. Their differing bytes remain different after placement.

## Replay from the repository root

Use the pinned image, Python 3.14 and Rust 1.95.0 for
x86_64-unknown-linux-gnu. The driver compiles the shim as an rlib
and emits application objects with edition 2021, opt-level 3,
overflow checks, PIE relocation model, two codegen units and ThinLTO.
The application uses `-Cllvm-args=-rotation-max-header-size=0` and
`-Cllvm-args=-disable-machine-sink`. It repeats the build and compiles
all three controls. Neither the probe nor the node runs.

```sh
p=research/work-items/RE-004-i3908-quote-vec-3dc5dd0
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -B "$p/check.py" | diff -u "$p/offline.log" -
python3 -B -m unittest discover -s tests -p test_quote_vec_3dc5dd0_115.py
python3 tools/byte_window_overlaps.py
```

The tests reuse the recorded objects without Rust. They check the
registry, reject all three controls, mutate every byte and binding
and corrupt relocation and unwind metadata.
