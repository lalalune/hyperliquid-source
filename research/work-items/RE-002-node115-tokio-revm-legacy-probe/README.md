# RE-002 #3929 · REVM legacy jump analysis

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

At `0x5bde030..0x5bde572`, Rust's panic locations identify all four
positions in `z_vendor/revm-bytecode/src/legacy/analysis.rs` for a
1,346-byte FDE. The public 41.0.0 implementation of `analyze_legacy`
reproduces the offsets, lines and columns using two codegen units.
The offsets below point to the RIP-relative displacement of each
location reference. Neither the compiler nor the linker received
the node's addresses or contents.

| Body offset | Source line | Column |
| ---: | ---: | ---: |
| 544 | 48 | 9 |
| 1,134 | 51 | 9 |
| 1,143 | 55 | 45 |
| 1,163 | 57 | 23 |

## Build controls and residuals

The [probe](probe.rs) takes the address of `Bytecode::new_legacy`.
Rustc 1.95.0 compiles the public REVM primitives and bytecode 41.0.0
archives from the [Wave 6 lock](../RE-002-node115-rust-vendor-wave6-census/w6_alloy_revm_deep/Cargo.lock)
with the [Wave 2b](../RE-002-node115-thinlto-wave2-census/w2b/) inputs.
These include Alloy primitives 1.5.2, Bytes 1.11.1, bitvec 1.1.1, and
tikv-jemallocator 0.6.0. The two archives meet their declared version
constraints. This probes one combination of public inputs. It does
not establish a unique release or the original Cargo dependency graph.

| Archive and configuration | Length | Four-byte fields | Position evidence |
| --- | ---: | ---: | --- |
| Wave 2b bytecode 11.0.1 | 1,361 | 39 | Four lines shifted by two |
| Wave 6 bytecode 41.0.0 | 1,178 | 33 | Three positions |
| 41.0.0, one unit | 1,361 | 39 | Four positions at different offsets |
| 41.0.0, four units | 1,347 | 36 | Four positions at different offsets |
| 41.0.0, two units | 1,346 | 36 | All four offsets and positions |

The unlinked one-unit and Wave 2b bodies have the same SHA-256 despite
their different line references. This shows why the checker also reads
the compiler's relocation records, linked references, and the node's
location records.

The two-unit candidate matches 1,223/1,346 bytes before linking and
1,225/1,346 after linking in both original builds. The 36 PC32, PLT32
and GOTPCREL fields account for 144 bytes. Outside those fields,
1,189/1,202 bytes agree. All 13 remaining differences occur inside
`+0x4e5..+0x4f3`, with only +0x4ed equal in that range.

The node reads capacity from `[rsp+0x30]` and skips deallocation if
zero, then checks the pointer in R15 for the empty sentinel 1. The
compiler checks the pointer first. Both jump to +0x51e on either
condition. On the other path, RDI receives R15 and EDX clears before
the indirect call at +0x518. A second site in each body uses the same
slot. The compiler identifies it as `_rjem_sdallocx`. Static decoding
checks the decision for all four truth assignments, including synthetic
ones. This is a local branch result only. The read order and possible
skipped load remain different.

The [checker](compare.py) rejects eight individual conditional-branch
mutations, omits each of the 36 fields and flips all 1,189 agreeing
bytes outside the fields one at a time. The two reserve calls at
+0x3fc and +0x426 lead to `0x5bde690`. The local linked helper agrees
in 136/142 bytes. The Shared cleanup at +0x4d1 leads to `0x161bbf0`
with 31/51 linked bytes equal. No registry entry, exact body, helper
or relocation credit is claimed.

## Offline replay

Use GNU binutils, cc, Rust 1.95.0, Python with tar extraction filters,
pyelftools 0.33 and Capstone 5.0.7. The [link driver](capture.py) saves
the defining ThinLTO object and passes the original arguments to cc.
The binaries are inspected statically and never run. The original
two clean probe roots reuse the same public prerequisite rlibs.
Their object files and linked executable were byte-identical.
Compiler fragments retain the [REVM MIT license](REVM-LICENSE-MIT).

From the repository root, build the prerequisite harnesses if needed.
Use a separate empty target directory per harness so the globs select
only one matching file per argument.

```sh
set -eu
p=research/work-items/RE-002-node115-tokio-revm-legacy-probe
(cd "$p" && sha256sum -c MANIFEST.sha256)
root=research/work-items/RE-002-node115
triple=x86_64-unknown-linux-gnu
RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --locked --offline \
    --target "$triple" --target-dir work/legacy-w2 \
    --manifest-path "$root-thinlto-wave2-census/w2b/Cargo.toml"
RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --locked --offline \
    --target-dir work/legacy-w6 \
    --manifest-path "$root-rust-vendor-wave6-census/w6_alloy_revm_deep/Cargo.toml"
d=work/legacy-w2/$triple/release/deps
d6=work/legacy-w6/release/deps
for k in a b; do
    python3 -B "$p/compare.py" --build --target-dir "work/legacy-probe-$k" \
        --cache "${CARGO_HOME:-$HOME/.cargo}"/registry/cache/index.crates.io-* \
        --serde "$d"/libserde-*.rlib --once-cell "$d"/libonce_cell-*.rlib \
        --alloy-primitives "$d"/liballoy_primitives-*.rlib --bitvec "$d"/libbitvec-*.rlib \
        --tikv-jemallocator "$d"/libtikv_jemallocator-*.rlib \
        --wave2 "$d"/thinlto_w2b-*.revm_bytecode-*.revm_bytecode.*-cgu.0.rcgu.o.rcgu.o \
        --wave6 "$d6"/w6_alloy*.revm_bytecode-*.revm_bytecode.*-cgu.0.rcgu.o.rcgu.o
done
```

Omit `--build` when using retained probe artifacts. The [records](records.json)
pin the unlinked comparison. Build-specific full hashes, linked
comparisons, helper differences, and symbol names are preserved in
[local.json](local.json). Add `--strict-local` to require identical
builds and linked bytes. Both original roots passed the [strict check](offline.log).
