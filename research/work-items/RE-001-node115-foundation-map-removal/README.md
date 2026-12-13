# RE-001 Occupied L1 map removal

Target Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The question is which instantiations of [OccupiedEntry::remove_entry](../../../src/node115-base/src/l1_map.rs) explain the five remaining short functions referring to `base/src/l1_map/entry.rs:210:39`. The larger caller at `0x23fea20` remains outside this result.

## Evidence

Each function returns the removed pair. The small branch selects a ring slot and shifts the shorter side via wrap_copy. An invalid index reaches `occupied entry index`. The tree branch calls remove_kv_tracking, updates length, and can replace an empty root with its child. Both calls to remove_leaf_kv in each tracked removal lead to the same body. That body calls the merge and left and right stealing helpers.

| Start | Size | Compatible key and value | Tree | Ring |
| --- | ---: | --- | --- | --- |
| 0x2424fb0 | 411 | u64, [u8; 21] | 0x1d65350 | 0x24e37f0 |
| 0x4da8a00 | 411 | u64, [u8; 21] | 0x4d35df0 | 0x5811050 |
| 0x4da8ba0 | 411 | [u8; 20], u64 | 0x4d37be0 | 0x580df70 |
| 0x4da8860 | 416 | (u64, u32), u64 | 0x4d366c0 | 0x5817e50 |
| 0x4da86a0 | 443 | [u32; 1] or [u8; 4], (u64, bool) | 0x4d35b60 | 0x58132d0 |

These are layout witnesses. Reversing the first and fourth pairs or substituting a scalar u32 for the last key still reproduces each outer function. Following its compiler relocation to the corresponding tree helper rejects all three substitutions. For example, the scalar-key version reads four bytes at stack offset 0x30 where the target reads eight. Both array keys reproduce all seven functions including the leaf and balancing code. The earlier single-codegen-unit build inlined more tree work and missed the short parents.

The [records](records.json) compare complete ELF FDEs and compiler object functions, masking only compiler-reported four-byte relocation fields. All 443 fields are checked separately. Direct calls require matching complete callees, memory copies bind to the two imported GLOB_DAT slots, and allocator and panic GOT entries resolve to the recorded addresses. Literals and sysroot Location contents agree. The first-party Location path and coordinates differ in the reconstruction and the verifier checks the linked path and coordinates separately. The fixed and imported endpoints are address or symbol checks only.

Five new first-party functions cover 2,092 bytes with 1,878 raw equal. Thirteen new rust-alloc bodies cover 15,862 bytes with 15,076 raw equal. The other 17 alloc functions cover 13,624 bytes and are rechecked under existing IDs. The [offline log](validation.txt) includes two builds, three incompatible layout controls, changes to an opcode, call, literal reference and GOT reference, and [tests](../../../src/node115-base/tests/map_removal.rs) at every split of selected ring sizes, through tree collapse and on an invalid occupied index. Nominal types, other callers, linked data identity and full Foundation identity remain open.

## Reproduction

Use the integrated MIT implementation and the locked [map helper dependencies](../RE-001-node115-foundation-map-helpers/Cargo.toml) with Rust 1.95.0 on Linux x86-64. The allocator retains upstream terms. The sysroot code is MIT OR Apache-2.0. The linked executable retains pointers for static inspection. Only the reconstructed tests run.

```sh
packet=research/work-items/RE-001-node115-foundation-map-removal
helpers=research/work-items/RE-001-node115-foundation-map-helpers
for build in c d; do
    export CARGO_TARGET_DIR="$PWD/work/foundation-wave20-integrated/helpers-$build"
    cargo +1.95.0 rustc -j4 --bin map-probe --manifest-path "$helpers/Cargo.toml" \
        --release --offline --locked -- --emit=obj,link -C save-temps
    d=$CARGO_TARGET_DIR/release/deps
    out=work/foundation-wave20-integrated/removal-$build
    mkdir -p "$out"
    rustc +1.95.0 --crate-name erase --edition=2024 -C opt-level=3 -C overflow-checks=yes \
        -C relocation-model=pie -C codegen-units=16 -C lto=thin -C save-temps --out-dir "$out" \
        -L "dependency=$d" --extern "node115_base=$(echo "$d"/libnode115_base-*.rlib)" \
        --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" "$packet/roots.rs"
    python3 "$packet/verify.py" "$out"
done
cargo +1.95.0 test --manifest-path src/node115-base/Cargo.toml --offline --locked --test map_removal
```
