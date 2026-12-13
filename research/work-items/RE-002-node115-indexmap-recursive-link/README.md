# RE-002 · Recursive IndexMap drops

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Five [Wave 20](../RE-002-node115-wave20-vendored-deps-census/) callers now match all 1,310 bytes, an increase of 196 over the original comparison. All 58 placements agree. A shift of eight changes 59 bytes. The 104 cross-substitutions fail, and all 271 previously tested helper combinations for these five still fail. No bytes are masked for the caller comparison.

## Independent recursive paths

The [previous packet](../RE-002-node115-indexmap-secondary-link/) exhausted the compatible fixed helper bodies. Here the public source still determines the complete callers and their relocation roles. The measured set of 312 drop bodies is cleared before scanning references and overflow descriptor pairs. All incoming transfers must decode inside a separate unwind range. The compiled callers release 104-byte elements. The evidence distinguishes element or slice iteration from vector cleanup by this stride, repeated capacity calculations and independent call paths.

| Caller | Normal target | Vector cleanup | Outside evidence |
| --- | --- | --- | --- |
| 0x1718340 | 0x171b840 | 0x1718540 | 0x1717e60 |
| 0x22fb7c0 | 0x23243d0 | 0x22fd3d0 | 0x22f96e0 and 0x2314c40 |
| 0x3d82ef0 | 0x3d96260 | 0x3d83de0 | 0x3d81c40 |
| 0x5b0b970 | 0x5b28480 | 0x5b0d350 | 0x5b0a5b0 and 0x5b1ca90 |
| 0x5b28e10 | 0x5b4f6a0 | 0x5b0d350 | 0x5b1ca90 and 0x5b28480 |

* In two regions a single 194-byte element drop jumps back to the measured caller. An independent 308-byte sibling with both matching overflow descriptors calls that element twice around a separate vector cleanup. The latter calls itself and the element three times.
* At `0x22fb7c0` both the 427-byte iteration path and the 284-byte vector cleanup step through 104-byte entries and call a common recursive child. Only the vector cleanup also scales capacity twice. A 147-byte sibling references this cleanup twice. Its two overflow loads contain an intervening register save, which the replay checks against the same established descriptors and panic slot.
* The final two callers share one cleanup. Outside 417- and 449-byte functions have identical direct call sequences and the same descriptor pair. They identify a 212-byte slice iterator, which calls the 205-byte measured entry, and a 92-byte vector cleanup, which calls the 427-byte outside iterator of the 300-byte entry. The 449-byte function itself is the element drop called by that iterator. Two independent callers of `0x5b28e10` lead to the matching descriptor pair, superseding the two location trials.

The real helper lengths or fixed bytes differ from the public generic probes. Those differences remain in `distinct_payloads`. This closes the earlier 312-caller IndexMap and IndexSet drop set only. There is no helper body, original payload identity, library or full-node equivalence claim.

## Replay

Use Rust 1.95.0, Python 3.14, pyelftools 0.33 and Capstone 5.0.7. Run from the repository root and repeat in a separate build directory. Neither executable is run.

```sh
set -e
packet=research/work-items/RE-002-node115-indexmap-recursive-link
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
