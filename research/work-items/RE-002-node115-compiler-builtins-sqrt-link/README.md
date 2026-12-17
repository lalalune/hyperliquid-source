# RE-002 · Resolve the RocksDB sqrt dependency from Rust source

The RocksDB C++ link needs an independent address for the C ABI sqrt symbol.
Both a fresh build of the published Rust 1.95.0 sources and the installed
compiler-builtins object define the same five-byte weak function. Exactly one
complete FDE in Linux x86-64 node #115 has that size and body, at 0x63efd60.
The input SHA-256 is
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The baseline revision is `3a0a1d0b83c21288cfd305e1b961f2f4bda21d1a`.

The scalar double-precision instruction and return have no relocations. The
[replay](rebuild.py) reads the 1.95.0 target library from rustup, checks its
[prior archive hash](../RE-002-node115-std-census/census.json) and independently
compiles the [official release sources](https://static.rust-lang.org/dist/rust-src-1.95.0.tar.xz).
The Rust source member number differs from the distributed object number.
No reference from RocksDB supplies the selection.

Using this first address and the [already measured order](../RE-002-node115-compiler-builtins-arithmetic-link/README.md),
the replay lays out 17 Rust sections with their source alignments and the linker
fill byte 0xcc. It resolves each arithmetic relocation by the earlier verified
bindings. The [entire 3,063-byte span](linked-code.bin) agrees at every position
through 0x63f0957 exclusive, including 2,905 function bytes and 158 fill bytes.
Only the first five bytes enter the register as a new function. This leaves the
earlier candidates and any existing attribution uncertainties intact.

The [placement report](linked-comparison.json) records both inputs, entry sizes,
symbols and full hashes. Substituting the single-precision prefix fails, as does
placing the same body at either neighboring aligned address. Omitting the fill
breaks the span comparison. Only source-derived code and generated padding are
stored. No target executable was run. The [Rust compiler-builtins license](../RE-002-node115-compiler-runtime-source-cohort/compiler-builtins-LICENSE.txt)
and [libm notices](../RE-002-node115-compiler-builtins-arithmetic-link/README.md)
apply to the corresponding material.

## Offline replay

Use x86-64 Linux with the Rust 1.95.0 toolchain, the pinned rust-src archive,
Python, Capstone and GNU binutils. Two separate builds reproduced these hashes.

```sh
p=research/work-items/RE-002-node115-compiler-builtins-sqrt-link
python3 -B "$p/rebuild.py" work/public-rust-dependency-recovery/sysroot/rust-src-1.95.0.tar.xz
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

```text
59dd0c198b8e5f3805052405fd01675d93d03b7e3909d80480d0744ed2c9f6d1 linked-code.bin
70725a02803769b2292a87b083fb743db9c7a38e1db536e068587de4b32132f2 linked-comparison.json
```
