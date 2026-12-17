# RE-002 · Node #115 `.plt` Stub Binding (278/278) & 100% `.text` Inter-FDE Gap Closure Audit

Issue #3929 (Node #115 acceptance audit — Release Requirement #4: executable `.plt`/`.init`/`.fini` stub closure and exact `.text` non-FDE gap classification for honest function-denominator bounds).
Target: Linux x86-64 hl-node #115, 105,896,032 bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (`artifacts/node/115/hl-node`).

## Bounded question and result

1. Does every one of node #115's `278` `.plt` entries jump cleanly to its exact `.rela.plt` `.got.plt` slot?
2. What accounts for the exact `1,058,519` bytes (`1.2644%`) of `.text` (`83,719,936` B) not covered by any of the `135,313` `.eh_frame` FDEs (`82,661,417` B)?

Measured directly from authenticated `artifacts/node/115/hl-node` by [plt_text_gap_audit.py](plt_text_gap_audit.py) and preserved in [records.json](records.json):

### 1. 100% `.plt`, `.init`, and `.fini` executable-stub closure

- **`.plt` (`0x63f0a30`, `4,464` bytes = `16` B PLT0 + `278 × 16` B stubs):** **278 / 278 (`100.00%`)** `ff 25 <disp32>` indirect jumps resolve to their exact `.rela.plt` `.got.plt` slot VAs.
- **`.init` (`0x63f0a00`, `27` B) & `.fini` (`0x63f0a1c`, `13` B):** exact byte digests pinned in `records.json`.

### 2. 100.0000% `.text` byte partition (`83,719,936` bytes, `0` unaccounted)

| `.text` partition bucket | Count | Bytes | % of `.text` |
| --- | ---: | ---: | ---: |
| Non-overlapping `.eh_frame` FDEs (0 overlaps, 0 outside `.text`) | 135,313 | 82,661,417 | 98.7356% |
| Pure inter-FDE alignment padding (`0xCC` INT3: 126,642 / 992,570 B; multi-byte NOP: 123 / 2,050 B; `0x90`: 5 / 7 B; mixed: 1 / 6 B) | 126,771 | 994,633 | 1.1880% |
| Non-padding FDE-less executable/constant regions | **4** | **63,886** | **0.0763%** |
| Unaccounted bytes | 0 | **0** | 0.0000% |
| **Total `.text`** | — | **83,719,936** | **100.0000%** |

The **only 4 non-padding FDE-less regions** in the entire 83.72 MB `.text` section are:

| Region VA range | Bytes | Identification |
| --- | ---: | --- |
| `0x1419326..0x14193f0` | 202 | CRT startup/teardown stubs (`deregister_tm_clones`, `register_tm_clones`, `__do_global_dtors_aux`, `frame_dummy`) |
| `0x62e46c3..0x62e5080` | 2,493 | Hand-written x86-64 asm routine without `.cfi` directives (`endbr64` + full GPR save at `0x62e4700`) |
| `0x633a4d2..0x6349360` | 61,070 | Hand-written x86-64 crypto/SIMD asm & embedded `.text` constant tables without `.cfi` directives |
| `0x63f0957..0x63f09d0` | 121 | Tail CRT/compiler stub immediately preceding `.init` |

This proves that `135,313` `.eh_frame` FDEs plus `994,633` B of pure alignment padding account for **99.9237%** of `.text`, bounding all FDE-less executable code in node #115 to exactly `63,886` bytes (`0.0763%`) across 4 pinned regions.

## Controls and limits

1. Pure-Python parser ([plt_text_gap_audit.py](plt_text_gap_audit.py)) authenticates `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) in place without executing the captured binary.
2. **Negative & corruption controls** (`plt_text_gap_audit.py --self-test` and `tests/test_audit_i8595_plt_text_gap_115.py`): rejects mismatched `.plt` stub target, altered `.plt` size, FDE overlap, FDE outside `.text`, unaccounted `.text` byte, and altered non-padding region count (6/6 fail closed).
3. **Limits:** Bounding FDE-less `.text` code to 4 regions (`63,886` B) does not establish per-component function denominators or close any component `identity` gate.

## Offline replay

```bash
p=research/work-items/RE-002-i3929-release-plt-and-text-gap-audit
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/plt_text_gap_audit.py" --self-test
python3 -m unittest -v tests/test_audit_i8595_plt_text_gap_115.py
```

Raw replay output is preserved in [offline.log](offline.log).
