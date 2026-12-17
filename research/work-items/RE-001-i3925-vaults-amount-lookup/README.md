# RE-001 #3925 · Third address lookup in vault amount accounting

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
MIT. Static only. ELF virtual addresses.

## Evidence

The [third lookup replay](../RE-001-node115-vault-weight-update/third-lookup/README.md)
established eager initialization, a tree or ring at +0x88, and the 56-byte
return pointee. This comparison reconstructs the load from its containing
context and the static LazyLock using the existing ThirdIndex and
ThirdValue types. Earlier fields are opaque. A wrapped ring hit forces the
default, then a ring and a tree miss return the same reference. The
standalone Rust test checks pointer identity and a tree hit.

The registered vault amount caller uses 0x44a95da via 0x64e6498.
The complete lookup [0x369a210, 0x369a3c2) has 391/434 raw-equal bytes,
390/390 outside 11 four-byte RELA fields. The [object bytes](body.hex)
are unplaced. The [record](comparison.json) includes raw differences and
every relocation. Two clean builds compare the complete symbols. Across
checkouts only Cargo path-dependent Rust and Lanon hash suffixes in the
metadata are ignored after all symbol bindings pass. A direct unwrap_or expression produced 555 bytes with
duplicated cold paths in the exploratory build. Eager map_or and the
identity closure preserve shared control flow in the committed build.
This does not establish original source spelling.

The verifier checks unmodified compiler operands and independently
decodes the target displacements. The six references to EMPTY identify
0x64fb8b0 and its state at +56. The complete 64-byte initial cell and
its sole initializer pointer agree with the
[constructor](../RE-001-i3925-vaults-third-default/README.md).
The external memcmp GLOB_DAT is 0x64dfb50. The Once call uses
0x64df9f0 to 0x5c87d50. Vtable 0x6468ce8 has layout (0, 8, 8) and
two verified methods. Both Location records compare full compiler paths,
line 219 and columns 20 and 49 in library/std/src/sync/once.rs.

The already attributed ring search and both std methods are dependencies
only. Their code, relocation sites and destinations are checked alongside
the caller. No extra window credit. The verifier rejects all 11 shifted
destinations and all 390 one-bit changes outside relocation fields.
This comparison does not address concurrency, poisoned cells, allocator
behavior, original type ownership or component identity.

## Replay

From the repository root with Python 3.12, pyelftools and Rust 1.95.0.
The [offline log](offline.log) trims temporary paths. Registration is
one-time only and rejects occupied intervals. Ordinary replay checks
the committed record, pins and overlaps without writing the registry.

```sh
p=research/work-items/RE-001-i3925-vaults-amount-lookup
python3 -Bu "$p/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path "$p/Cargo.toml"
cargo +1.95.0 test --offline --locked --release --manifest-path "$p/Cargo.toml"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
