# RE-002 · Outside callers of IndexMap and IndexSet drops

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Offline static follow-up to the [drop](../RE-002-node115-indexmap-drop-link/), [cleanup](../RE-002-node115-indexmap-cleanup-link/), [family](../RE-002-node115-indexmap-drop-family-link/) and [stride](../RE-002-node115-indexmap-stride-link/) comparisons. Start from the 16 callers lacking independent placements after those packets. Recover eight complete unmasked FDEs. The other eight remain open.

| FDE start | Length | Gain over registry | Shift mismatches | Witness |
| --- | ---: | ---: | ---: | --- |
| 0x16bb350 | 205 | 43 | 11 | Shared outside callers |
| 0x179a4b0 | 172 | 28 | 7 | Outside caller with both descriptors |
| 0x27841e0 | 205 | 44 | 11 | Shared outside caller |
| 0x2e04150 | 243 | 32 | 9 | Shared outside caller |
| 0x2e05a10 | 303 | 48 | 12 | Shared outside caller |
| 0x2e062c0 | 247 | 32 | 8 | Shared outside caller |
| 0x3ddc580 | 243 | 29 | 8 | Immediate, otherwise unreferenced cleanup |
| 0x50f2580 | 205 | 43 | 11 | Shared outside callers |
| Total | 1,823 | 299 | 77 | |

The baseline is `ad44ac2fb4e44a55188ce134e288f31c3870ca89`. Seven of these earlier results were nearest-reference trials. The eighth, 0x27841e0, was a failed nearest assignment. The outside caller at 0x2742530 references both the measured function and cleanup at 0x2776a10 along with the matching hashbrown descriptor pair. This resolves all eight remaining differing bytes in that function.

The scan excludes all 312 measured drop FDEs. Decode each outside parent from its own unwind start. Check direct relative transfers to a measured body and, when needed, to an independent compatible cleanup FDE. Require the two matching hashbrown location references and overflow transfer inside the same parent. When multiple witnesses exist, require agreement. For the previously unpaired 243-byte caller, exclude the 14 assigned 120-byte cleanups and scan references to all remaining candidates. Just one has no detected direct external calls or jumps, address loads or RELATIVE pointers. It starts at the first 16-byte boundary after the caller's FDE. This is a layout inference tested by the raw comparison. Indirect references outside the scanned forms may exist.

All eight substitutions of a different location fail. No measured relocation supplies a destination. The four `caller_only` records retain the distinct underlying generic payloads in `distinct_payloads`, including different lengths or fixed-byte differences. Outside helpers, payloads and the broader dependency carry no new credit. No claim is made for the original concrete types.
## Replay

Use Rust 1.95.0, Python 3.14, pyelftools 0.33 and Capstone 5.0.7. Run from the repository root and repeat in a separate build directory. Neither executable is run.

```sh
set -e
packet=research/work-items/RE-002-node115-indexmap-parent-link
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
