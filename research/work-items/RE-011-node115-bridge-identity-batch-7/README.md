# RE-011 · #3917 · Bridge validator set hash path

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `8712e668a`. Follow the dispatcher's direct call at 0x45263b1
through the two callers of the [tag 4 encoder](../RE-011-node115-bridge-identity-batch-6/).
The third comparison accounts for the temporary set's unwind edge.

## Observations

* 0x3676390 reserves 104 bytes. The call at 0x36763a0 uses GOT slot
  0x64e8cd8, resolved to 0x3675e90. The return storage is borrowed by
  0x3b5eaf0 at 0x36763ac. Normal cleanup tests three capacities at
  +0, +24 and +48 and releases buffers at 20, 20 and 32 bytes per
  element. Unwinding calls 0x36dc810 at 0x367641a.
* 0x3b5eaf0 copies the 20-byte elements individually and uses memcpy
  for the 32-byte elements. Checked allocation and partial releases
  are included. The load at 0x3b5ecb2 addresses the first 16 bytes of
  the unique 18-byte string `updateValidatorSet` at 0x7b1c0e. The
  remaining two bytes come from the immediate 0x7465 at 0x3b5ecbc.
  The epoch comes from +72. The call at 0x3b5ed5c targets 0x44e8f00.
* Following that call the zeroed state uses rate 136 and delimiter 1.
  The absorber and finalizer bind to 0x5cda910 and 0x5cdad40 through
  the same two slots as the [agent](../RE-011-node115-bridge-identity-batch-3/).
  The ABI output buffer is released after finalization.

The [probe](probe.rs) models owned vectors and cloning a set before
assembling the tuple. Names and the borrowed request type are inferred.
Its opaque input size cannot be established from the forwarded pointer.
The conversion at 0x3675e90 and sponge helpers are imports. The Rust
encode wrapper supplies the direct call boundary. Its body is excluded.
No execution of captured code, byte transplantation or normalization.

## Full symbols and FDEs

| Role | ELF VA | Length | Object equal | RELA fields | Placed equal |
| --- | --- | ---: | ---: | ---: | ---: |
| Adapter | 0x3676390 | 151 | 125 | 7 | 151 |
| Hash builder | 0x3b5eaf0 | 1215 | 1120 | 24 | 1215 |
| Set drop glue | 0x36dc810 | 89 | 77 | 3 | 89 |

[Records](records.json) include raw differences, bindings and comparison
results. The first two windows contribute 1366 first-party bytes. The
89-byte destructor is charged to rust-core. Each complete object agrees
outside genuine four-byte ELF relocations. The [verifier](verify.py)
blanks all three FDEs before finding the literal, GOT entries and PLT
binding. It applies the compiler addends at the indicated addresses
and checks every byte. All 34 one-byte addend shifts and eleven
instruction mutations are rejected. Two fresh builds agreed.

The initial per-vector iterator copy produced 1267 bytes for the builder.
Cloning the whole set with a slice copy for each address recovered the
copy loops. With ordinary stack coloring, the compiler shared temporary
tuple and sponge storage (0x238 frame). Disabling that LLVM pass gives
the observed independent storage (0x2b8 frame). This is a reproduction
setting. Original build flags, exception tables, linkage of the entire
program and complete bridge coverage remain open. No gate change.

## Offline replay

Python 3.12.3, GNU binutils 2.42, Rust 1.95.0 with opt-level 3, checked
overflow, ThinLTO, 16 codegen units, `-Cllvm-args=-no-stack-coloring`
and tikv-jemallocator 0.6.0.

```sh
p=research/work-items/RE-011-node115-bridge-identity-batch-7
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x3676390 --stop-address=0x3676427 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3b5eaf0 --stop-address=0x3b5efaf artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x36dc810 --stop-address=0x36dc869 artifacts/node/115/hl-node
python3 "$p/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/bridge/Cargo.toml
make catalogue
make verify test catalogue-check
```
