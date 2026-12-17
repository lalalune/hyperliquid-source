# RE-002 · OpenSSL destructors and RawVec growth in node 115

The Linux x86-64 target is `artifacts/node/115/hl-node` with SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This packet reproduces five additional complete .text FDEs, 842 bytes in
foundation, without masks. Three rust-core drop functions (654 bytes)
were absent from registry commit `7f3e2974cc08230c6aeda35d3b9e5f7513f27092`.
Two rust-alloc grow_one entries (188 bytes) retained unlinked source bytes.
The verifier preserves their existing IDs with start and length after
validating each full extent. New entries include start and exclusive end.

## Independent placement

The [exporter](export.py) reads six unlinked sections from existing Rust
1.95.0 ThinLTO objects. The [source metadata](source-fields.json) records
the complete input object SHA-256, section number, size, symbol, alignment,
ELF relocation and body SHA-256 for each. The two harnesses are
[sv1](../RE-002-node115-thinlto-std-vendor-census/sv1/Cargo.toml) and
[w3_alloy25](../RE-002-node115-thinlto-wave3-census/w3_alloy25/Cargo.toml).
The raw source bodies come exclusively from ET_REL compiler outputs.
Both Cargo locks are checked. Source rights remain with the upstream
[Rust contributors](RUST-LICENSE-MIT), [Hyper](HYPER-LICENSE) and
[Rust OpenSSL authors](../RE-002-node115-openssl-error-link/OPENSSL-LICENSE).

1. The [Rust SSL error proof](../RE-002-node115-openssl-error-link/README.md)
   establishes ten .data.rel.ro drop slots in five Display and Error pairs.
   Both entries of each pair must point to the same complete FDE. The three
   consecutive sv1 destructors independently place the local std::io::Error
   drop in the SSL destructor. The destructors for ErrorStack at 0x5d00e60
   and 0x5d01270 and for SSL Error at 0x5d01340 are additional matches.
2. The two 94-byte [Wave 3](../RE-002-node115-thinlto-wave3-census/README.md)
   candidates are the first two code sections of the retained Hyper unit.
   Both call its third section, finish_grow. The verifier follows source order
   and 16-byte alignment. The already registered finish_grow and both
   std::io::Error drops are independently relinked and excluded from credit.
   The first method at 0x5d01490 comes from the prior proof. These four
   consecutive functions give 363 code bytes and rust-lld reproduces the
   21 alignment bytes through exclusive VA 0x5d01610. The resulting 384-byte
   interval has SHA-256 `c6625e2ecbe71c3cd5c664dca0b9c678ac0e6fcd6e482a76722a0100048a1942`.
3. Unique GOT entries refer to the previously located jemalloc and
   sysroot helpers. The PLT order identifies _Unwind_Resume. The verifier
   resolves all 24 fields using source symbols and external or local
   placement, including 11 in the five new or upgraded matches. Shifting
   each field independently by one fails comparison. Control hashes are
   retained. No captured instruction operands are used to construct code.

## Replay

The [offline log](offline.log) records tool versions and the actual export
and link replay. From the repository root, with pyelftools 0.33, GNU as
and Rust 1.95.0 installed, run the following. The source sections and
their relocations are retained so the offline link does not require a
fresh copy of either original build directory.

```sh
p=research/work-items/RE-002-node115-openssl-drop-link
d="$(mktemp -d)"
git show 7f3e2974cc08230c6aeda35d3b9e5f7513f27092:research/byte-windows.json > "$d/base.json"
python3 -B "$p/rebuild.py" --registry "$d/base.json"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

To replay the original export use `python3 -B "$p/export.py" --deps "$deps"`
on the original post-ThinLTO target directory under
`x86_64-unknown-linux-gnu/release/deps`. To produce new objects with
the same profile, first set OPENSSL_DIR to the extracted signed archive
described in the SSL proof. With all locked crate archives cached, run
the following. Fresh builds can change object hashes, names and indices.
Inspect the full function sections and RELA data when comparing builds.

```sh
export CARGO_TARGET_DIR="$d/target" CARGO_BUILD_JOBS=4 OPENSSL_STATIC=0
export RUSTFLAGS="-C save-temps"
for fixture in thinlto-std-vendor-census/sv1 thinlto-wave3-census/w3_alloy25; do
    cargo +1.95.0 build --offline --locked --release --target x86_64-unknown-linux-gnu \
      --manifest-path "research/work-items/RE-002-node115-$fixture/Cargo.toml"
done
```

The compiled node was never executed. The three missing OpenSSL TypeId
functions, deployed dynamic libraries and whole-node reconstruction remain
open.
