# RE-002 #3929 · REVM journal rollback and thread-local storage

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Observation

The unwind extent `0x5be3400..0x5be3b49` contains 15 references to
`z_vendor/revm-context-interface/src/journaled_state/entry.rs` locations,
each feeding a call through the same slot. The compiler and the linker
preserve all 15 line and column pairs at the same instruction offsets for
`<JournalEntry as JournalEntryTr>::revert` from REVM context-interface
41.0.0. Other public versions serve as controls. This narrows the source
and build configuration without identifying every crate revision.

| Context-interface | Linked length | Line and column pairs in common |
| --- | ---: | ---: |
| 19.0.3 | 4,729 | 1/15 |
| 41.0.0 | 1,865 | 15/15 |
| 43.0.2 | 1,917 | 0/15 |

The existing Wave 6 executable compilation produces 1,854 bytes and two
direct TPOFF32 accesses at offsets `0x418` and `0x427`. Compiling the
[probe](probe.rs) as a Rust static library produces the correct extent
with a TLSLD pair for Foldhash's `PER_HASHER_NONDETERMINISM`. Linking
the static library into a PIE with LLD changes the 12 bytes at +0x409
from `488d3d00000000e800000000` to `66666664488b042500000000`. The
latter equals the complete target instruction. No target bytes,
destinations or observed TLS offsets are supplied to the compiler or
linker. No field is patched after linking.

## Differences

The unmodified compiler code agrees in 1,657 of 1,865 bytes. The linked
code agrees in 1,673 of 1,865. Of 57 ordinary PC32, PLT32 and GOTPCREL
fields, 56 still differ. Excluding their full 228 bytes for diagnostics
leaves 1,633 of 1,637 equal bytes. The two DTPOFF32 fields at +0x425
and +0x432 remain in this comparison. Both encode -0x30 in the local
link and -0x578 in the target. Their four differing bytes occur at
+0x425, +0x426, +0x432 and +0x433.

The only equal ordinary field at +0x60d calls a sibling 192 bytes
before the parent in both links. The local symbol is
`revm_state::types::TransientStorage::remove_value`. Its 189-byte extent
corresponds to `0x5be3340..0x5be33fd` with 174/189 raw bytes equal,
both before and after linking. Its four fields differ. All 173 bytes
outside the fields match. The [checker](compare.py) tests 57 ordinary
field omissions and 12 individual flips of the relaxed sequence,
then 173 sibling literal flips and four sibling field omissions.

[Records](records.json) preserve all raw difference offsets.
[Local metadata](local.json) includes the older 1,854-byte candidate
and the actual compiler relocation tables. No exact body, helper,
TLS layout, or registry credit is claimed.

## Offline replay

The paired compiler roots and a third clean run used the same public
rlibs from the existing locks. Their object and executable files were
identical across those runs. For prerequisite builds, use the cached
dependencies and the locked [std-vendor](../RE-002-node115-thinlto-std-vendor-census/sv2/),
[Wave 6](../RE-002-node115-rust-vendor-wave6-census/w6_alloy_revm_deep/)
and [Wave 3](../RE-002-node115-thinlto-wave3-census/w3_alloy25/) harnesses.
The compiler fragments retain their [MIT license](REVM-LICENSE-MIT).

```sh
set -eu
p=research/work-items/RE-002-node115-tokio-revm-journal-probe
(cd "$p" && sha256sum -c MANIFEST.sha256)
root=research/work-items/RE-002-node115
triple=x86_64-unknown-linux-gnu
for item in 19:thinlto-std-vendor-census/sv2 43:thinlto-wave3-census/w3_alloy25; do
    v=${item%%:*}
    h=$root-${item#*:}
    RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --locked --offline \
        --target "$triple" --manifest-path "$h/Cargo.toml" --target-dir "work/journal-$v"
done
h=$root-rust-vendor-wave6-census/w6_alloy_revm_deep
RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --locked --offline \
    --manifest-path "$h/Cargo.toml" --target-dir work/journal-41
d=work/journal-41/release/deps
for k in a b; do
    python3 -B "$p/compare.py" --target-dir "work/revert-$k" --build \
        --rlib19 work/journal-19/$triple/release/deps/librevm_context_interface-*.rlib \
        --rlib41 "$d"/librevm_context_interface-*.rlib \
        --rlib43 work/journal-43/$triple/release/deps/librevm_context_interface-*.rlib \
        --prior "$d"/w6_alloy*.revm_context_interface-*.revm_context_interface.*-cgu.6.rcgu.o.rcgu.o
done
```

Use Python 3, pyelftools 0.33, Capstone 5.0.7, GNU readelf, ar, cc
and the Rust 1.95.0 toolchain's LLD. Omit `--build` to reuse existing
probe outputs. Add `--strict-local` to require the original archive,
object and executable metadata. [Offline log](offline.log) records a
strict run. Neither the node nor the probe was executed.
