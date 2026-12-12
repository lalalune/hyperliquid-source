# RE-002 · Secondary IndexMap drop calls

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Offline static follow-up to the [outside caller comparison](../RE-002-node115-indexmap-parent-link/). Test only the last eight unresolved drops from that packet, keeping all earlier trials and failed placements. Raw equality below uses the baseline at `ad44ac2fb4e44a55188ce134e288f31c3870ca89`.

| FDE | Length | Gain | Shift mismatches |
| --- | ---: | ---: | ---: |
| 0x174fcd0 | 205 | 44 | 11 |
| 0x4e4e020 | 205 | 41 | 11 |
| 0x5959ee0 | 205 | 34 | 11 |
| Total | 615 | 119 | 33 |

The first two were trials. The third previously failed at both direct calls, with seven remaining mismatches. All three now match raw caller bytes. The generic payload FDEs differ from the source layout probes and receive no credit. The packet records their separate code hashes and length or fixed-byte differences. No original concrete type, whole-library or whole-node claim follows.

1. Compile the same locked harnesses and recover the complete registered templates and outside cleanup candidates. Clear all 312 measured drop FDEs before looking for direct incoming transfers. Decode the immediate parent from its actual FDE start, then follow its direct calls into separate 417-byte functions. Only use paths reaching a payload compatible with the outside cleanup call. Exclude cycles back into the measured caller.
2. For 0x174fcd0 the secondary function also references the matching cleanup and both hashbrown overflow locations. For 0x4e4e020 the adjacent next drop is an independently placed 247-byte specialization. Its immediately preceding aligned cleanup matches the 86-byte template and reaches the independently witnessed payload. For 0x5959ee0 only one of the 80 compatible cleanup bodies has no external direct call or jump, address load or dynamic RELATIVE reference detected in the scan. Its external payload agrees with the independently followed path. The layout and reference-count inferences depend on the forms scanned. The final unmasked comparison tests the assignments.
3. Test every cleanup combination without using the measured fields to assign addresses. Across the eight callers there are 511 combinations. Only the three predicted placements reproduce all open fields. At 0x1718340, 0x3d82ef0 and 0x5b0b970 none of the 37 candidates reproduces any open field. At 0x22fb7c0 and 0x5b28e10 none of the 80 reproduces both fields. Those five callers need other codegen or helper evidence.

Across these disjoint packets 307 of the original 312 IndexMap and IndexSet drop callers have independent raw matches. This narrow denominator excludes helper bodies and other methods.
## Replay

Use Rust 1.95.0, Python 3.14, pyelftools 0.33 and Capstone 5.0.7. Run from the repository root and repeat in a separate build directory. Neither executable is run.

```sh
set -e
packet=research/work-items/RE-002-node115-indexmap-secondary-link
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
