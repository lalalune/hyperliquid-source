# RE-002 · IndexMap entry stride and payload groups

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison of 43 more registered Wave 20 indexmap drop FDEs. Every claim here concerns only its caller. Nine different generic payload FDEs remain unmatched. Retain their separate lengths, hashes and fixed-byte differences in `distinct_payloads`.

| Entry stride | Callers | Unmasked bytes | Gain over registry | Shift mismatches |
| ---: | ---: | ---: | ---: | ---: |
| 96 | 15 | 3,195 | 603 | 171 |
| 120 | 11 | 2,255 | 438 | 123 |
| 160 | 10 | 2,130 | 395 | 110 |
| 192 | 7 | 1,491 | 280 | 79 |
| Total | 43 | 9,071 | 1,716 | 483 |

The [original drop set](../RE-002-node115-indexmap-drop-link/) and the [cleanup](../RE-002-node115-indexmap-cleanup-link/) and [family](../RE-002-node115-indexmap-drop-family-link/) results remain intact. All previous direct matches are excluded. The earlier nearest-cleanup experiment had 41 trials and two failures here. The new assignments recover ten more raw bytes at 0x3cf7210 and 0x3cfdb60. The unlinked baseline remains `ad44ac2fb4e44a55188ce134e288f31c3870ca89`.

## Evidence

1. Rebuild the locked two-program harness and recover the complete original compiler templates, their fields and their disjoint outside cleanup candidates. Derive each entry width twice from the source object's multiplication or shift-and-add instructions on normal and unwind paths.
2. Each cleanup calls a complete separate payload FDE. Require full instruction decoding, a matching pointer increment or address calculation and the independently resolved jemalloc deallocation GOT slot. For **grouping these outside FDEs only**, zero four-byte RIP-relative displacements and direct call or jump displacements leaving the FDE. Record every normalized offset, original destination, raw SHA-256 and normalized SHA-256. The measured callers have no such normalization.
3. Require one distinct payload copy per independently bracketed hashbrown descriptor pair. Compare cleanup counts against caller populations in address order. Require a unique minimum total count difference. When one caller pair shares a clone, infer that pair from the smallest consecutive caller gap. For surplus cleanups compare all increasing assignments. Retain the alternatives and require a unique minimum distance. These are inferences about codegen unit ordering. The complete raw comparisons test them.
4. Cross-check the 96-byte and 120-byte groups by their common external call target in both overlapping cohorts. Check all four transfers in each cohort. For the 160-byte and 192-byte groups the only external reference in the corresponding payloads must be the verified allocator slot. No measured operand supplies an address. All 43 alternative cleanup controls fail. The separate shifted-field control breaks every caller.

No payload implementation, first-party code, dependency-wide result or whole-node gate is credited.
## Replay

Use Rust 1.95.0, Python 3.14, pyelftools 0.33 and Capstone 5.0.7. Run from the repository root and repeat in a separate build directory. Neither executable is run.

```sh
set -e
packet=research/work-items/RE-002-node115-indexmap-stride-link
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
