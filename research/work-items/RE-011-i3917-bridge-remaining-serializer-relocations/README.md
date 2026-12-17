# RE-011-i3917-bridge-remaining-serializer-relocations

Zero-peeking relocation placement for all **10 remaining masked first-party `bridge` (`#3917`) serializer windows (`6,995 B`, `228` relocations)** in Linux x86-64 Node `#115` (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`), strictly disjoint from `RE-001-i3917-bridge-serialize-and-seq-raw-equal` (`11` windows).

## Summary (`199 / 228` relocations placed, `0` rejected, `+733` raw-equal B -> `6,890 / 6,995 B = 98.50%`)

| Window ID | Bytes | Relocs Placed | Raw-Equal Gain | Post Raw-Equal | Status |
|---|---:|---:|---:|---:|---|
| `node115-fp-ser2-bridge-290c9f0` | `326` | `9/9` | `+36` | `326/326` (`100.00%`) | **100% raw-equal** |
| `node115-i3917-bridge-state-serializer-291e600` | `1,088` | `24/30` | `+87` | `1,067/1,088` (`98.07%`) | 6 unregistered callees masked |
| `node115-fp-ser5-bridge-291ea40` | `922` | `31/35` | `+116` | `906/922` (`98.26%`) | 4 unregistered callees masked |
| `node115-fp-ser3-bridge-291f650` | `498` | `19/20` | `+75` | `494/498` (`99.20%`) | 1 unregistered callee masked |
| `node115-fp-ser3-bridge-291fcb0` | `381` | `13/14` | `+52` | `377/381` (`98.95%`) | 1 unregistered callee masked |
| `node115-i3917-bridge-state-serializer-44d2370` | `1,066` | `22/29` | `+80` | `1,040/1,066` (`97.56%`) | 7 unregistered callees masked |
| `node115-i3917-bridge-state-ser-44d27a0` | `814` | `30/33` | `+104` | `805/814` (`98.89%`) | 3 unregistered callees masked |
| `node115-fp-ser3-bridge-44d3100` | `498` | `19/20` | `+67` | `495/498` (`99.40%`) | 1 unregistered callee masked |
| `node115-fp-ser2-bridge-5925a60` | `326` | `9/9` | `+33` | `326/326` (`100.00%`) | **100% raw-equal** |
| `node115-i3917-bridge-state-serializer-5afb950` | `1,076` | `23/29` | `+83` | `1,054/1,076` (`97.96%`) | 6 unregistered callees masked |

## Zero-Peeking Witness Sources

No target window `.text` bytes are ever read to predict relocation destinations:
- **GOT slots (`3` slots):** unique `.rela.dyn` `R_X86_64_RELATIVE` entries matching registered `foundation` windows (`node115-thinlto-5c54800`, `node115-std-1680e60`, `node115-std-1681da0`).
- **`.rodata` field/struct labels:** `1`-hit unique `.rodata` scans plus CGU-band `2`-hit / `3`-hit anchor scans (`b"DepositInvalidated"`).
- **Panic-path `.rodata` / `.data.rel.ro` locations:** independently recovered from held-out non-`bridge` `ser3` witnesses (`node115-fp-ser3-dex-registry-29012e0` for Band 0, `node115-fp-ser3-assets-44a5f70` for Band 1).
- **Callee VAs:** looked up by registered window ID in `byte_progress.load_registry(ROOT)`.
- The `29` unregistered callees remain honestly masked in `comparison.json`.

## Verification & Controls

- Deterministic, post-promotion safe (`inputs.json` pins immutable unlinked source excerpts + prior relocations; held-out witnesses unwrap `prior_candidate`).
- Negative controls: `199/199` `+8 B` target-VA shift controls rejected, `10/10` 1-bit flip controls rejected, `10/10` byte-reversal controls rejected.
- Staged component-scoped `byte_progress.load_coverage` verification: exact `10/10` relocation-qualified windows (`6,890/6,995 B` raw-equal, `2` newly 100% raw-equal, `0` non-reloc diffs).

```bash
python3 -O research/work-items/RE-011-i3917-bridge-remaining-serializer-relocations/rebuild.py
python3 -O -m unittest -v tests/test_bridge_i3917_remaining_serializer_relocations_115.py
```
