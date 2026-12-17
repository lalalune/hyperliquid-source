# RE-002 · IndexMap and IndexSet drop sites

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Offline static reconstruction of the [Wave 20 vendored census](../RE-002-node115-wave20-vendored-deps-census/) drop subset. The pinned registry baseline is `ad44ac2fb4e44a55188ce134e288f31c3870ca89`. It contains 311 IndexMap and IndexMapCore bodies and one IndexSet body in this subset. The original relocation-qualified records and all controls remain unchanged.

| Classification | Complete FDEs | Bytes covered | Additional raw equal bytes | Shifted mismatches |
| --- | ---: | ---: | ---: | ---: |
| Independently placed | 149 | 26,522 | 4,011 | 1,067 |
| Nearest-reference trial | 2 | 352 | 49 | 15 |
| Partial with independent location | 0 | 39,389 | 5,172 | 1,382 |
| Partial with trial location | 0 | 1,203 | 155 | 42 |

The two complete trials are `node115-w20-vendored-deps-179a4b0` and `node115-w20-vendored-deps-5b29240`. The partial archive spans 156 bodies with independent locations plus five with trial locations. The 353 unplaced PC-relative calls go to generic value-drop and cleanup helpers. No partial body earns full-match credit. The linked and partial archives cover 67,466 bytes. Out of 2,797 relocation fields, 2,444 predict the raw operand. No masks are applied at comparison.

## Evidence

1. Rebuild two binaries of the published Wave 20 harness using the locked crates including indexmap 2.7.1, hashbrown 0.15.2 and tikv-jemallocator 0.6.0. Match all 23 unlinked body hashes, relocation offsets, addends, kinds and complete unwind extents. Identify the fixed deallocation GOT slot from the named native allocator helper, the unwind PLT entry from dynamic relocations, and both core panic slots from independent complete fixed callee signatures and unique GOT pointers.
2. The compiled drop sites share two address loads with a short branch and an indirect overflow call. Each hashbrown source path, line and column identifies eight location descriptors in the node. Exclude all 312 measured FDEs before scanning for the compiled sequence with the same two descriptor classes, exact branch layout and panic slot. There are 915 outside occurrences with eight one-to-one location pairs.
3. For 305 callers the preceding and following outside references agree on the exact descriptor pair. These independent references bound each placement. The other seven use distance alone and remain trials. No measured operand selects any candidate address. The report includes the 212 distinct outside references used as witnesses.
4. Verify every unmasked byte against node #115. Swapping in the next complete valid descriptor pair fails for both displacements in all 312 callers. A separate control shifts every accepted field by eight. The JSON keeps all unresolved calls, displacements of the competing location pairs, and the original raw counts.

The two-binary build emits the same unlinked section bytes and relocation layouts under alternate representative types for `5043de40…` and `1408e7e5…`. The former is a 180-byte layout shared by IndexMap and IndexMapCore. The latter is a 247-byte Vec-bearing layout. Both identities appear in the template list. The layouts establish neither the exact original generic types nor a unique source graph. No whole-crate or whole-node gate changes.

## Replay

Use Rust 1.95.0, Python 3.14, pyelftools 0.33 and Capstone 5.0.7. Run from the repository root and repeat in a separate build directory. Neither executable is run.

```sh
set -e
packet=research/work-items/RE-002-node115-indexmap-drop-link
vd=research/work-items/RE-002-node115-wave20-vendored-deps-census
(cd "$packet" && sha256sum -c MANIFEST.sha256)
tmp=$(mktemp -d)
target=x86_64-unknown-linux-gnu
git show ad44ac2fb4e44a55188ce134e288f31c3870ca89:research/byte-windows.json > "$tmp/registry.json"
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --offline --locked -j1 --release \
  --manifest-path "$vd/harness/Cargo.toml" --target "$target" --target-dir "$tmp/build" \
  -p hl_w20_vd_binb -p hl_w20_vd_bin
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$vd" "$tmp/build/$target/release/deps"
```
