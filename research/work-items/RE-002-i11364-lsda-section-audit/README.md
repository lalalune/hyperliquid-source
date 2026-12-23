# RE-002 #11364 · Whole-section `.gcc_except_table` / `.eh_frame` / `.eh_frame_hdr` audit & 7 `native` open windows

- **Component ID**: unwind records and exception tables across components (delivery area 4 of #3929, issue #11364)
- **Target**: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Toolchain**: `rustc 1.95.0 (59807616e 2026-04-14)`, GCC/G++ `13.3.0-6ubuntu2~24.04.1`, Ubuntu 24.04 x86-64 glibc (`Scrt1.o`, `libc_nonshared.a`)
- **Claim status**: observation (byte-complete parse of all three unwind sections, all CIE/LSDA `.rela.dyn` slots, and fresh rebuild/comparison of all 7 remaining `native` open windows); inference (why LLD retains 5,269 orphaned LSDAs from discarded/folded functions while stripping their FDEs from `.eh_frame`)
- **Scope**: 100% of `.eh_frame` (`7,803,772` B), `.eh_frame_hdr` (`1,082,516` B), and `.gcc_except_table` (`2,900,276` B) = `11,786,564` bytes, plus the 7 `native` open windows in [RE-002-node115-unwind-comparison/open.tsv](../RE-002-node115-unwind-comparison/open.tsv). No code window is registered and no acceptance gate changes. Static parsing and compilation only; no captured binary or compiled object is executed.

## 1. Whole-section unwind byte accounting (`11,786,564 / 11,786,564` B = 100%, `0` unaccounted)

| Section | VA range | Section bytes | Accounted breakdown | Unaccounted |
| --- | --- | ---: | --- | ---: |
| `.eh_frame` | `0xca6ed8..0x1418404` | `7,803,772` | 3 CIEs (`88` B) + `135,313` FDEs (`7,803,680` B) + `4` B zero terminator | `0` |
| `.eh_frame_hdr` | `0xb9ea40..0xca6ed4` | `1,082,516` | 12 B header (`01 1b 03 3b`) + `135,313` sorted `(start, fde)` pairs (`1,082,504` B), byte-equal SHA-256 `f5b75e576a2eb73c5f41dec52ace27c4a1f12ea57ed6468ab315140ba14c4bc9` | `0` |
| `.gcc_except_table` | `0x16c2c0..0x4303f4` | `2,900,276` | `52,682` FDE-referenced LSDAs (`2,667,338` B) + `5,269` orphaned/unreferenced LSDAs (`116,852` B) + `116,086` B zero alignment padding | `0` |
| **Total** | | **`11,786,564`** | | **`0`** |

### `.gcc_except_table` structure and orphaned LSDA finding

Previous unwind summaries accounted for the `52,682` FDE-referenced LSDAs (`2,667,338` B) and left the remaining `232,938` bytes (`2,900,276 - 2,667,338`) treated as alignment. Walking `.gcc_except_table` byte-by-byte reveals **zero unparsed bytes** and three contiguous linker regions:

| Region | VA range | Referenced LSDAs (bytes) | Orphaned LSDAs (bytes) | Zero padding | Alignment rule |
| --- | --- | ---: | ---: | ---: | --- |
| `rust_main` (CIE 1, `rust_eh_personality`) | `0x16c2c0..0x405c1c` | `48,004` (`2,526,700` B) | `3,777` (`83,870` B) | `115,666` B | 100% 4-byte aligned (`va % 4 == 0`) |
| `cpp` (CIE 2, `__gxx_personality_v0`) | `0x405c1c..0x4303e4` | `4,677` (`140,625` B) | `1,492` (`32,982` B) | `417` B | 1-byte aligned (`mod 4` = `{0,1,2,3}`) |
| `rust_tail` (CIE 1, `0x63f0210`) | `0x4303e4..0x4303f4` | `1` (`13` B) | `0` (`0` B) | `3` B | 4-byte aligned |
| **Total** | `0x16c2c0..0x4303f4` | **`52,682` (`2,667,338` B)** | **`5,269` (`116,852` B)** | **`116,086` B** | **`2,900,276` B exact** |

- Every referenced LSDA has a unique VA (`0` shared, `0` overlaps).
- All `5,269` orphaned LSDAs parse cleanly as valid DWARF LSDA tables (`3,155` with `TType=0xff`, `2,114` with `TType=0x9b`), with `0` overlaps against referenced LSDAs. `2,281 / 5,269` are byte-identical to a referenced LSDA. Inference: LLD strips dead/deduplicated FDEs when linking `.eh_frame`, while retaining `.gcc_except_table` records from input sections without `SHF_LINK_ORDER` (or COMDAT/ICF-discarded bodies).
- **All unwind-referenced `.rela.dyn` slots**:
  - CIE 1 personality slot `0x64efa28` -> `0x5cad7b0` (`rust_eh_personality`, `48,005` FDEs).
  - CIE 2 personality slot `0x64fee68` -> `__gxx_personality_v0` (`libstdc++.so.6`, `4,677` FDEs).
  - LSDA non-null type-table slots: all `5` resolve to `0x64fee78` (`_ZTISt9exception`, `libstdc++.so.6`) — `2` inside referenced C++ LSDAs and `3` inside orphaned C++ LSDAs (plus `1,378` referenced and `125` orphaned null catch-all `0` type slots).

## 2. Closing all 7 remaining `native` open windows (`12,338 / 12,338` = 100%)

The bulk run left `7` `native-libraries` complete FDEs (`188` FDE bytes, `4` LSDA bytes) open in `open.tsv`. All `7` now compare `result = equal` via `tools/unwind_compare_115.py`:

| Start VA | Window ID | FDE B | LSDA B | Source object | Result | Why missed in bulk run |
| --- | --- | ---: | ---: | --- | --- | --- |
| `0x1419300` | `node115-crt-1419300` | 20 | 0 | `glibc/Scrt1.o` (`_start`) | `equal` | System CRT object not built by cargo |
| `0x161dcf0` | `node115-bzip2-internal-error` | 24 | 0 | `bzip2-sys-0.1.12+1.0.8/lib.rs` (`bz_internal_error`) | `equal` | Wrapper compiled `-C panic=abort` |
| `0x606d9f0` | `node115-rocksdb-link-606d9f0` | 24 | 0 | `librocksdb-sys-0.11.0+8.1.1` `iostats_context.cc` (`__tls_init`) | `equal` | `R_X86_64_TLSLD` -> LE relaxation not in `compare.py` |
| `0x606dd10` | `node115-rocksdb-link-606dd10` | 32 | 0 | `librocksdb-sys-0.11.0+8.1.1` `perf_context.cc` (`__tls_init`) | `equal` | `R_X86_64_TLSLD` -> LE relaxation not in `compare.py` |
| `0x61c4080` | `node115-rocksdb-link-61c4080` | 40 | 4 | `librocksdb-sys-0.11.0+8.1.1` `random.cc` (`rocksdb::Random::GetTLSInstance`) | `equal` | `R_X86_64_TLSLD` -> LE relaxation not in `compare.py`; 4 B LSDA `ffff0100` (`__gxx_personality_v0`) |
| `0x63f09d0` | `node115-crt-63f09d0` | 24 | 0 | `glibc/libc_nonshared.a(atexit.oS)` (`atexit`) | `equal` | System CRT archive not built by cargo |
| `0x63f09f0` | `node115-crt-63f09f0` | 24 | 0 | `glibc/libc_nonshared.a(pthread_atfork.oS)` (`__pthread_atfork`) | `equal` | System CRT archive not built by cargo |

Combined with the `12,331` `native-libraries` windows in `RE-002-node115-unwind-comparison/results.tsv`, **100.00% (`12,338 / 12,338`)** of all `native-libraries` complete FDEs in node #115 have `result = equal` (`0` open).

## Reproduce & Controls

```sh
p=research/work-items/RE-002-i11364-lsda-section-audit
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" --self-test
python3 -B -m unittest tests.test_i11364_lsda_section_audit_115 -v
```

Six negative/corruption controls are verified in `--self-test` and [offline.log](offline.log): nonzero `.gcc_except_table` pad byte, corrupted `.eh_frame` zero terminator, missing `_ZTISt9exception` relocation slot, corrupted `.eh_frame_hdr` entry, altered `native7.tsv` record digest, and mutated `TLSLD -> LE` instruction sequence (all 6 rejected).
