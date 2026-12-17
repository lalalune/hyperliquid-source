# RE-011 · #3917 · Bridge validator set encoders and token cleanup

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `f6d13bcbd`. Can the two validator set tuple encoders from the
[bridge closure](../RE-011-node115-bridge-closure/) and their shared
unwind targets be compiled in full?

## Observations

The dispatcher at 0x4526230 calls 0x3676390 at 0x45263b1. That function
calls 0x3b5eaf0 at 0x36763ac, which calls 0x44e8f00 at 0x3b5ed5c.
Tag 6 goes directly to 0x44ea040 at 0x4526ac5. The verifier checks
the four direct calls, their enclosing FDEs and all five comparison extents.

The five-token path allocates 200 bytes. Its first two tags are 6 and 4.
The three later arrays each have their own length, allocation guard at
floor(isize::MAX / 40), loop and release. Their input descriptors start
at +0x18, +0x30 and +0x68. The first two loops consume 20 bytes per
element and the third consumes 32. Each handles pairs followed by an
optional trailing element. The epoch at +0x48 occupies 32 bytes here.
The six-token path has a 240-byte allocation, powers at +0x48, epoch
at +0x60 and one extra word loaded from +0x80 at 0x44ea4ff.

[Independent Rust probe](probe.rs) models those widths. The interpretation
of the vectors as hot addresses, cold addresses and powers follows the
[request layout](../bridge-request-abi-all-tags-115/). The input model
in src/bridge supplies u64 values before widening. The full token slice
encoder at 0x169e350 remains an external dependency. No dependency
source was copied. The captured program and probe are never executed.

## Comparison

| Role | ELF VA | Bytes | Object equal | RELA fields | Placed equal | Registry |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| Tag 4 | 0x44e8f00 | 1940 | 1813 | 32 | 1940 | New vendored-crates |
| Tag 6 | 0x44ea040 | 1972 | 1654 | 32 | 1782 | Excluded |
| Outer token | 0x44e1830 | 401 | 349 | 13 | 401 | New rust-core |
| Vector | 0x44e3500 | 192 | 169 | 6 | 192 | Already registered |
| Recursive token | 0x3d8fae0 | 401 | 349 | 13 | 401 | Already registered |

The [records](records.json) retain the complete object and placed comparisons
including the negative result. Map closures compiled with two units gave
1942 and 1974 bytes. Generic vector conversion through a trait matches
the cleanup flags for tag 4. In tag 6 the compiler clears the upper nonce
limbs after the token stores. The target clears them before those stores.
190 differing bytes remain within offsets 0x4c6 through 0x596 inclusive.
No instruction differences were masked or normalized.

Binding uses the unique .rela.dyn GOT slot for each allocator, error
handler and slice encoder. Local and imported token drops must remain
distinct. Two nine-entry PC-relative table searches identify 0x7d0074
and 0x7bdfb4. The [placement procedure](../RE-011-node115-bridge-identity-batch-4/)
requires empty compiler relocation fields and checks signed displacement
width. The two new windows agree outside all 45 ELF relocation fields and
then over all 2341 bytes after placement. Every shifted addend, ten
non-relocation mutations and merging the two token destinations fail
the comparison. This does not establish the upstream linker layout,
exception tables or a complete function denominator. No gate change.

## Offline replay

Python 3.12.3, GNU binutils 2.42, Rust 1.95.0 with opt-level 3, checked
overflow, ThinLTO, two codegen units and tikv-jemallocator 0.6.0.

```sh
p=research/work-items/RE-011-node115-bridge-identity-batch-6
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x44e8f00 --stop-address=0x44e9694 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x44ea040 --stop-address=0x44ea7f4 artifacts/node/115/hl-node
python3 "$p/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/bridge/Cargo.toml
make catalogue
make verify test catalogue-check
```
