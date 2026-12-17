# RE-002 · Signed itoa writers and shared decimal tables

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. All seven registered itoa callers from [wave 5](../RE-002-node115-rust-vendor-wave5-census/README.md) and [wave 6](../RE-002-node115-rust-vendor-wave6-census/README.md) are covered. The comparison uses the original registry at `ad44ac2fb4e44a55188ce134e288f31c3870ca89`. Static analysis only.

| Evidence | Signed FDE starts (hex) | Original equal | Final equal | Shift control mismatches |
| --- | --- | ---: | ---: | ---: |
| Shared sections with an outside unsigned writer | 243bda0, 25fb620, 25fb780, 50fbbf0, 50fbd50, 5c57960 | 1,996 | 2,160 | 44 |
| Isolated writer, trial | 1704b70 | 320 | 348 | 7 |

Six direct full matches gain 164 bytes. The one exact trial gains 28. All 2,508 caller bytes are compared unmasked. All 44 direct and five trial fields agree. The 22 outside unsigned writers are anchor evidence only. No credit for those bodies, scalar type identity, first-party behavior, crate version or a complete dependency.

## Source and placement

1. Rebuild the earlier ThinLTO harnesses. The old `itoa 0.4.8` source for `IntegerPrivate::write_to` recovers every unresolved signed section and relocation shape. However, its location descriptors refer to lines 271 and 280 of `src/lib.rs`. Neither occurs under the deployed vendor path. Preserve these negatives in `earlier`.
2. Compile [itoa 1.0.11](https://crates.io/crates/itoa/1.0.11) unmodified. [writers.rs](writers.rs) asks for function pointers via the public `Integer` trait bound. This forces rustc to emit the actual `Sealed::write` sections for four integer types into one object. The signed bytes and typed relocations agree with the old source. The locations now name lines 215 and 224. Verify the compiler's complete 200-byte decimal table, source path suffix, dynamic pointer, length, line and column. There are 34 candidate tables, ten locations for line 215 and 28 for line 224.
3. Find all full FDEs compatible with the two unsigned sections outside the measured seven. Authenticate each of five u32 and 17 u64 helpers against its entire compiled section. The three table references must agree and point to an exact full table. Both location references must name the same qualified descriptor. The core overflow GOT slots are resolved from compiled helpers and the subtraction literal. Check the unsigned callers against both slots. The outside helper operands supply anchor evidence. They cannot count toward the result.
4. The compiled order is i32, i64, u32, u64 with 16-byte alignment. Require strictly increasing subruns of these sections with successive target FDEs and no gaps except alignment. In four runs an unsigned peer of the same width refers to the exact same two data sections in the source object. Require every unsigned table reference in that run to agree. The sole same-width peer supplies the two section bases without any proximity ranking. These direct placements depend on the shared-section layout established in this probe. They do not identify the original codegen units.
5. The isolated i32 writer has no such peer. Exclude all seven signed callers from an outside RIP-relative LEA index. Only one full table and one qualified location lack such references. This elimination is a trial because the index does not prove the absence of other uses. Freeze all choices, including controls, before comparing the signed fields. Apply signed little-endian `S+A-P` without masks.
6. Moving each destination by eight bytes breaks all 49 fields. As a separate negative control, substitute another verified same-width helper's identical table and location at different addresses. The control archive retains all seven resulting bodies and 80 unequal bytes. The partial archive is empty.

## Offline replay

Rust 1.95.0, Python 3.14, pyelftools 0.33 and Capstone 5.0.7. Repeat in another target directory. The [1.0.11 archive](https://static.crates.io/crates/itoa/itoa-1.0.11.crate) is checked against its crates.io SHA-256 before extraction. The two older Cargo builds use their existing lockfiles. No harness or captured binary is executed.

```sh
set -e
packet=research/work-items/RE-002-node115-itoa-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
tmp=$(mktemp -d)
target=x86_64-unknown-linux-gnu
git show ad44ac2fb4e44a55188ce134e288f31c3870ca89:research/byte-windows.json > "$tmp/registry.json"
for name in 5-census/w5_alloc_collections 6-census/w6_chrono_ruint_keccak_itoa
do
  path=research/work-items/RE-002-node115-rust-vendor-wave$name
  RUSTFLAGS='-C save-temps' cargo +1.95.0 build -j1 --offline --locked --release \
    --manifest-path "$path/Cargo.toml" --target "$target" --target-dir "$tmp/build"
done
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$tmp/build/$target/release/deps" \
  "$HOME"/.cargo/registry/cache/*/itoa-1.0.11.crate
```
