# RE-007-i3916-risk-drops-and-push-wave1

Clean-room `#![forbid(unsafe_code)]` `rustc 1.95.0` compiled-byte reconstruction of **4** previously unmatched first-party `risk` (Issue `#3916`) FDEs in Linux x86-64 **Hyperliquid `hl-node` #115** (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Verified Results (#115)

- Matched first-party `risk` FDEs: **4** (**403 B**, **0** non-relocation diffs)
- Pure-ELF `.rela.dyn`/`.dynsym`/`.rela.plt` relocations placed (zero `risk` `.text` peeking): **5 / 9**
- Newly 100% raw-equal FDEs: **0** (**391 / 403 B** raw-equal)
- Deterministic `--double-build`: **PASS** (byte-identical `unlinked.bin` across two independent builds)
- Negative controls: `5/5` +8B shift, `4/4` 1-bit flip, `4/4` +1B VA shift, `4/4` exact reversibility

| Window ID | Target VA | Size | Raw-Equal | Relocs Placed | Label |
| --- | --- | ---: | ---: | ---: | --- |
| `node115-i3916-w1-risk-3d16b20` | `0x3d16b20..0x3d16b84` | 100 B | 96/100 B | 2/3 | `Vec<(String, u64)>::push (risk #3916, 0x3d16b20)` |
| `node115-i3916-w1-risk-22ff590` | `0x22ff590..0x22ff5f5` | 101 B | 99/101 B | 1/2 | `drop_in_place::<Vec<Item632>> CGU 1 (risk #3916, 0x22ff590)` |
| `node115-i3916-w1-risk-2777f20` | `0x2777f20..0x2777f85` | 101 B | 97/101 B | 1/2 | `drop_in_place::<Vec<Item632>> CGU 2 (risk #3916, 0x2777f20)` |
| `node115-i3916-w1-risk-5b10160` | `0x5b10160..0x5b101c5` | 101 B | 99/101 B | 1/2 | `drop_in_place::<Vec<Item632>> CGU 3 (risk #3916, 0x5b10160)` |

## Reproduction

```bash
cargo +1.95.0 test --manifest-path research/work-items/RE-007-i3916-risk-drops-and-push-wave1/Cargo.toml --offline --locked
python3 -O -B research/work-items/RE-007-i3916-risk-drops-and-push-wave1/verify.py --double-build
python3 -O -B -m unittest -v tests/test_risk_i3916_drops_and_push_wave1_115.py
```
