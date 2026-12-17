# RE-002 · JSON enum reader placements

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Offline static evidence only. Scope is all 139 [wave 2](../RE-002-node115-serde-monomorph-wave2-census/README.md) and 92 [wave 3](../RE-002-node115-serde-monomorph-wave3-census/README.md) `serde_json` windows. The baseline is the registry at `ad44ac2fb4e44a55188ce134e288f31c3870ca89`.

| Complete FDE classification | Count | Bytes | Before equal | Direct fields only | After equal | Shifted field mismatches in bytes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Exact with trials | 69 | 29,613 | 27,380 | 27,679 | 29,613 | 602 |
| Partial | 162 | 54,337 | 48,647 | 49,325 | 53,221 | 1,243 |

No entire caller is independent of trial placements. The 55 wave 2 and 14 wave 3 exact records gain 2,233 raw equal bytes. Partial records gain 4,574 with 1,116 bytes still differing. The closest partial has three unequal bytes. The separately compiled 14 switch tables match all 1,312 bytes and are excluded from caller totals.

## Method and limitations

1. Verify the pinned digest, previous FDE starts, lengths, unresolved body hashes and typed relocation offsets. Rebuild 92 distinct caller templates from locked Rust sources. Use the original harness names to find compatible object sets. The earlier proofs, target operand destinations and table addresses are excluded as inputs to placement. Existing enum stand-ins use metadata informed by the target. Matching here is limited to the generic dependency bodies `serde_json::de::{VariantAccess,UnitVariantAccess}` implementing `EnumAccess::variant_seed`. No claim about original first-party types, behavior, crate revision or build graph follows.
2. The [helper resolver](../RE-002-node115-serde-json-helper-link/README.md) excludes all 231 callers from the outside reference index. For each candidate source location descriptor, count outside FDEs that independently refer to it and call a source-compatible reader or error wrapper. Count each destination at most once per FDE. The winner must have three or more votes and exceed all other candidates combined. All four contexts select the same `StrRead` slot (0x64e08f8). Where a parse call is present, require an emitted caller alias using this reader. The location selection and the resulting votes remain trials.
3. Find candidate visit calls among full compatible outside FDEs for all eligible `Visitor::visit_str` aliases. Require the compiler's ordered array of literal byte strings and lengths to agree across aliases before testing a variant table. Index all corresponding dynamic pointer/length pairs, preserving duplicate occurrences. A literal can use a table pointer only when its position is unique and aliases agree. Rank alternates through independent outside references as in the helper packet. The symbol and object identify a representative emitted caller, not a unique generic type. No credit is taken for stand-in code or strings.
4. Compare the complete signed PC-relative jump vectors. Apply signed 32-bit `S+A-P` to zero compiler fields. Compare every unmasked byte only after proposing the placements. Preserve raw bytes for all 231 bodies, all 153 rejected guesses, and 136 superseded predictions including three that agreed. Of 2,095 relocations, 245 direct and 1,560 trial fields agree. Keep the 290 others unresolved. Perturbing each accepted destination by eight bytes breaks all 1,805 fields.

## Offline replay

Rust 1.95.0, Python 3.14, pyelftools 0.33 and Capstone 5.0.7. Run from the repository root. Repeat with fresh target directories. Wave 3's `harness_w2_e0` repeats a wave 2 build. Wave 7 supplies external runtime evidence. No built executable or node needs to run.

```sh
set -e
packet=research/work-items/RE-002-node115-serde-json-variant-link
aux=research/work-items/RE-002-node115-rust-vendor-wave7-census/w7_serde_json_rmp_exact
(cd "$packet" && sha256sum -c MANIFEST.sha256)
tmp=$(mktemp -d)
target=x86_64-unknown-linux-gnu
git show ad44ac2fb4e44a55188ce134e288f31c3870ca89:research/byte-windows.json > "$tmp/registry.json"
RUSTFLAGS='-C save-temps' cargo +1.95.0 build -j1 --offline --locked --release \
  --target "$target" --target-dir "$tmp/enc" --manifest-path "$aux/Cargo.toml"
for s in 2/w2_e0 2/w2_e1 2/w2_e2 3/harness_aliases 3/harness_main 3/harness_w2_e0
do
  d=research/work-items/RE-002-node115-serde-monomorph-wave$(dirname "$s")-census/$(basename "$s")
  RUSTFLAGS='-C save-temps' cargo +1.95.0 build -j1 --offline --locked --release \
    --manifest-path "$d/Cargo.toml" --target "$target" --target-dir "$tmp/build"
done
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$tmp/enc/$target/release/deps" "$tmp/build/$target/release/deps"
```
