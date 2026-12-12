# RE-002 · hashbrown raw table lookups and cleanup

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. This extends the [Wave 20 vendored census](../RE-002-node115-wave20-vendored-deps-census/) by placing the remaining 21 hashbrown FDEs, ten lookups and eleven cleanup functions. Comparison uses unmodified hashbrown 0.15.2 and indexmap 2.7.1 sources in the locked harness. No captured binary is run.

All 21 bodies compare equal without masking, improving 4,476 raw equal bytes to 5,171. All 179 relocations are placed, including 86 panic locations, 86 GOT fields and seven allocator transfers. Shifting each field by eight changes 181 bytes. The 93 other complete descriptor assignments fail every tested location field. There are zero trials and zero partials.

## Placement evidence

1. Rebuild ten whole object sections, checking their unlinked hashes, relocation lists, extents and unwind boundaries. Reuse the [reserve packet](../RE-002-node115-hashbrown-reserve-link/) input checks and allocator, panic and vendor path resolvers. Exclude all 47 measured hashbrown FDEs from the outside index. This removes any dependence on the reserve callers of `0x3ddd030` and `0x3ddcee0`. These two helpers were inputs only there and first counted here.
2. Identify 188 dynamic location descriptors for the two source paths by RELATIVE address, file length, line and column. Connect adjacent 24-byte records and records loaded by the same outside FDE. Validate each outside RIP-relative LEA by decoding instructions from its unwind start. Thirteen edges from outside code join distinct runs. The JSON records these witnesses. Require no repeated source key in a group.
3. The isolated pair at `0x649ec88` has no surviving outside loads. It lies strictly within the address range of just one connected group beginning at `0x649e8b8`. Its two keys are missing from that group. Accept that unique placement. The intervening hashbrown 0.16.1 descriptors use a different file and do not qualify.
4. Select the group from the preceding and following matching outside loads for hashbrown line 2489, column 9 in cleanup routines or line 1886, column 29 in lookups. For 20 bodies those disjoint witnesses agree. For the boundary lookup at `0x3ee6fb0`, the immediately adjacent preceding function and the separate caller at `0x3ed4360` both reference `0x647a970`. The caller directly calls this lookup at `0x3ed439a` and all seven of its vendor descriptors agree on the same group. Keep the conflicting following reference in the report.
5. Place each PC-relative field from those independent destinations. Only then compare raw compiler bytes to the registered target. Preserve the linked archive, per-field support, competing displacements and all unmasked hashes.

Together with the 26 reserve bodies this accounts for all 47 registered Wave 20 hashbrown windows, 56,061 bytes. This denominator excludes other censuses, unregistered methods, vendor sources, data and other versions. Application generic types and the full node remain unresolved.

## Replay

Use Rust 1.95.0, Python 3.14, pyelftools 0.33 and Capstone 5.0.7. Run from the repository root and repeat in a separate build directory. Neither executable is run.

```sh
set -e
packet=research/work-items/RE-002-node115-hashbrown-raw-link
vd=research/work-items/RE-002-node115-wave20-vendored-deps-census
(cd "$packet" && sha256sum -c MANIFEST.sha256)
tmp=$(mktemp -d)
target=x86_64-unknown-linux-gnu
git show ad44ac2fb4e44a55188ce134e288f31c3870ca89:research/byte-windows.json > "$tmp/registry.json"
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --offline --locked -j1 --release \
  --manifest-path "$vd/harness/Cargo.toml" --target "$target" --target-dir "$tmp/build" \
  -p hl_w20_vd_binb -p hl_w20_vd_bin -p hl_w20_vd_binc -p hl_w20_vd_bing -p hl_w20_vd_binh
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$vd" "$tmp/build/$target/release/deps"
```
