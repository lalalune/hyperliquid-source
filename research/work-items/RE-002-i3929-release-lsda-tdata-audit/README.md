# RE-002 · Node #115 `.gcc_except_table` DWARF LSDA (52,682 Tables / 400,843 Call-Sites) & `.tdata` Slot Anatomy

Issue #3929 (Node #115 acceptance audit — Release Requirement #4: exception/unwind LSDA metadata and static TLS `.tdata` initialization layout).
Target: Linux x86-64 hl-node #115, 105,896,032 bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (`artifacts/node/115/hl-node`).

## Bounded question and result

What is the exact internal call-site, cleanup, action, and `ttype` structure of all `52,682` DWARF LSDAs inside node #115's `2,900,276`-byte `.gcc_except_table` section, how does it compare against our offline-built `src/hl-node` release binary, and which exact slots of the `2,848`-byte `.tdata` static TLS initialization image are non-zero?

Measured directly from authenticated `artifacts/node/115/hl-node` by [lsda_tdata_audit.py](lsda_tdata_audit.py) and preserved in [records.json](records.json):

### 1. Complete `.gcc_except_table` DWARF LSDA anatomy (`52,682` LSDAs / `400,843` call-sites)

| Binary / CIE | LSDAs | With `ttype` | Call-sites | No-LP | Cleanup-only (`action=0`) | With action (`action!=0`) | Call-site table bytes | Out-of-FDE CS / LP |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Target #115 Rust (`CIE @0x39672c`) | 48,005 | 28,789 | 380,257 | 125,436 (32.99%) | 191,477 (50.35%) | 63,344 (16.66%) | 2,162,777 | **0 / 0** |
| Target #115 C++ (`CIE @0x730230`) | 4,677 | 543 | 20,586 | 5,078 (24.67%) | 14,604 (70.94%) | 904 (4.39%) | 116,919 | **0 / 0** |
| **Target #115 total** (`2,900,276` B) | **52,682** | **29,332** | **400,843** | **130,514** | **206,081** | **64,248** | **2,279,696** | **0 / 0** |
| Rebuilt `src/hl-node` Rust (`83,664` B) | 355 | 138 | 1,935 | 732 (37.83%) | 997 (51.52%) | 206 (10.65%) | 10,670 | **0 / 0** |

- **100% bounds integrity:** Every one of the `400,843` call-site ranges and every non-zero landing pad lands strictly inside its owning FDE (`cs_outside_fde = 0`, `lp_outside_fde = 0`, `lpstart_custom = 0`).
- **Structural Rust 1.95.0 match:** Rebuilt `src/hl-node` (`panic = "unwind"`) reproduces the same DWARF LSDA call-site distribution (~51% cleanup-only, ~33–38% no-LP, ~11–17% action-bearing, `lpstart_custom = 0`), with an explicit scale gap of `355 / 48,005` Rust LSDAs (`0.74%`) and `0 / 4,677` C++ LSDAs.

### 2. Static TLS `.tdata` non-zero initialization slot census (`2,848` bytes / `356` qwords)

- **SHA-256:** `3a3c3472fbb12b91dc0f2b0ea7e01917a9d6879f53fe59cbd79c17a5a6cb137c` (exact match with `RE-002-node115-load-segment-tls-layout`).
- **Sparsity:** Only **38 / 2,848 bytes (`1.33%`)** across **34 / 356 8-byte qwords** are non-zero (complete 34-entry `(offset, u64_hex)` table preserved in `records.json`), including `0x8` alignment sentinels (`+16`, `+64`), `(1000, 1000)` packed `u32` pair (`+368: 0x3e8000003e8`), `0xffff` (`+376`), and `thread_local!` `State::Uninit` (`0x1`) initialization flags.
- **Rebuilt `src/hl-node` comparison:** `.tdata` is `32` B (`4` qwords) + `.tbss` `48` B vs target's `2,848` B + `1,632` B.

## Controls and limits

1. Pure-Python parser ([lsda_tdata_audit.py](lsda_tdata_audit.py)) authenticates `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) in place without executing the captured binary.
2. **Negative & corruption controls** (`lsda_tdata_audit.py --self-test` and `tests/test_audit_i8595_lsda_tdata_115.py`): rejects out-of-FDE call-site, out-of-FDE landing-pad, altered LSDA total, altered call-site total, altered `.tdata` SHA-256, and altered `.tdata` non-zero qword count (6/6 fail closed).
3. **Limits:** This packet maps DWARF LSDA call-site/action/ttype structure and `.tdata` initializers without assigning semantic variable names to all 34 non-zero TLS slots or claiming full `.gcc_except_table` byte equivalence.

## Offline replay

```bash
p=research/work-items/RE-002-i3929-release-lsda-tdata-audit
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/lsda_tdata_audit.py" --self-test
python3 -m unittest -v tests/test_audit_i8595_lsda_tdata_115.py
```

Raw replay output is preserved in [offline.log](offline.log).
