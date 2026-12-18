# RE-001 #3929 · Which constants occupy [0x479408, 0x47b2d0)?

Foundation, vendored-crates. Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Discovery base fe2c24cc17. The [curve source link](../RE-002-node115-curve25519-link/README.md)
resolved operands by constant length and hash. This comparison identifies
the six source declarations and checks their full compiled data sections.

## Observed layout

| Start | Bytes | u64/constants.rs declaration | Registered FDE starts | PC32 references |
| --- | ---: | --- | --- | ---: |
| 0x479408 | 40 | SQRT_M1 | 0x168c760 | 1 |
| 0x479430 | 7680 | AFFINE_ODD_MULTIPLES_OF_BASEPOINT | 0x168ded0 | 2 |
| 0x47b230 | 40 | RR | 0x168fc40 | 1 |
| 0x47b258 | 40 | R | 0x168fc40 | 1 |
| 0x47b280 | 40 | EDWARDS_D2 | 0x168e800, 0x1690f30 | 9 |
| 0x47b2a8 | 40 | EDWARDS_D | 0x1690c60 | 1 |

Each VA equals its .rodata file offset. The 64 entries at 0x479430 have
three fields in y_plus_x, y_minus_x, xy2d order. Each field has five
little-endian u64 limbs. Both LEAs at 0x168e3ac and 0x168e5d9 select
the same complete array. The eight undefined references in the object
containing the 0x168e800 routine resolve to one definition in a sibling
object. One further operand uses that definition locally. Count it once.

The [replay](replay.py) verifies the crate archive against the sv1 lock,
packs the named literal arrays and independently extracts [compiled
sections](compiled.bin) in VA order. Each consumer must agree with its
registered complete FDE and linked bytes. Select rebuilt code by the
recorded unlinked body digest. Require the same PC32 relocation and
constant across all such candidates, including identical operator bodies.
The [records](records.json) give raw instruction bytes, offsets, addends
and hashes. Every RIP-relative operand decodes to the earlier linked
destination. Section bytes match source and node byte for byte without
masks. Moving either boundary by shifting each window one byte in either
direction fails. Single-bit flips at the first, middle and last positions
produce only the expected mismatches.

## Reproduce

From the repository root on Linux x86-64 with rustc/cargo 1.95.0
(59807616e), Python 3.12.3 and Capstone 5.0.7. Two separate target
directories reproduced [the same log](offline.log). The existing
exercise driver forces code generation and is never executed.
See the [crate license](../RE-002-node115-curve25519-link/CURVE-LICENSE).

```sh
p=research/work-items/RE-001-node115-dalek-rodata
driver=research/work-items/RE-002-node115-curve25519-link/exercise.rs
m=research/work-items/RE-002-node115-thinlto-std-vendor-census/sv1/Cargo.toml
triple=x86_64-unknown-linux-gnu
cargo +1.95.0 fetch --locked --target "$triple" --manifest-path "$m"
for out in work/dalek-a work/dalek-b; do
  mkdir -p "$out/objs"
  CARGO_PROFILE_RELEASE_LTO=false cargo +1.95.0 build -j5 --offline --locked --release \
    --manifest-path "$m" --target "$triple" --target-dir "$out/rlib" --package curve25519-dalek-ng@4.1.1
  RUSTFLAGS='-C save-temps' cargo +1.95.0 build -j5 --offline --locked --release \
    --manifest-path "$m" --target "$triple" --target-dir "$out/thin" --package curve25519-dalek-ng@4.1.1
  t="$PWD/$out/thin/$triple/release/deps"
  rustc +1.95.0 --edition=2021 --crate-name=curve_probe -Copt-level=3 -Coverflow-checks=yes \
    -Clto=thin -Csave-temps -Cembed-bitcode=yes --extern curve25519_dalek_ng=$(echo "$t"/libcurve25519_dalek_ng-*.rlib) \
    -Ldependency="$t" --out-dir "$out/objs" "$driver"
  python3 -B "$p/replay.py" "$out" ~/.cargo/registry/cache/*/curve25519-dalek-ng-4.1.1.crate > "$out/result"
  cmp "$p/offline.log" "$out/result"
done
objdump -d --start-address=0x168be70 --stop-address=0x16912e6 artifacts/node/115/hl-node
(cd "$p" && sha256sum -c MANIFEST.sha256)
make catalogue-check
```

Use --register on the replay and regenerate with make catalogue for
registration. This is static data evidence only. It leaves the original
build graph, other PC32 destinations, behavior and whole-ELF identity
open. No code, relocation or unwind credit. Next check neighboring
vendor constants against their own registered consumers.
