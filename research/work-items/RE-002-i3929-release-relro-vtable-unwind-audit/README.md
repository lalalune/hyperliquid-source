# RE-002 · Node #115 `.data.rel.ro` Vtables, `.eh_frame` CIE/LSDA Unwind, `.init_array`, and `.dynsym` Audit

Issue #3929 (Node #115 acceptance audit — Release Requirement #4: data, vtables, relocations, exception/unwind metadata, constructors, and dynamic symbol integration).
Target: Linux x86-64 hl-node #115, 105,896,032 bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (`artifacts/node/115/hl-node`).

## Bounded question and result

How do node #115's complete `.eh_frame` exception/unwind tables (`135,313` FDEs across `7,803,772` bytes + `2,900,276`-byte `.gcc_except_table`), `.data.rel.ro` vtable/pointer arrays (`964,136` bytes), `.init_array` global constructors (`168` entries), and `.dynsym` dynamic imports (`508` undefined symbols) partition between Rust and C++ code — and where is the remaining unmatched code concentrated?

Measured directly from authenticated `artifacts/node/115/hl-node` by [relro_unwind_audit.py](relro_unwind_audit.py) and preserved in [records.json](records.json):

### 1. Complete `.eh_frame` CIE & exception-personality partition (135,313 / 135,313 FDEs = 100%)

| CIE offset | Augmentation | Personality target | Total FDEs | Total FDE bytes | Matched FDEs (snapshot) | Matched bytes % | Remaining gap (bytes) |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| `0x0` | `zR` | None (no LSDA) | 82,631 | 25,531,775 | 57,583 (69.69%) | 59.36% | 10,376,671 |
| `0x39672c` | `zPLR` | `0x5cad7b0` (`rust_eh_personality`, via `0x64efa28`) | 48,005 | 53,220,972 | 14,630 (30.48%) | 20.18% | **42,478,876** |
| `0x730230` | `zPLR` | `__gxx_personality_v0` (via `0x64fee68`, `libstdc++.so.6`) | 4,677 | 3,908,670 | **4,677 (100.00%)** | **100.00%** | **0** |
| **Total** | **3 CIEs** | **52,682 unique LSDAs (0 outside `.gcc_except_table`)** | **135,313** | **82,661,417** | **76,890** | **36.06%** | **52,855,547** |

Key finding: **100.00% (`4,677 / 4,677`, `3,908,670 B`) of C++ unwinding FDEs (`__gxx_personality_v0`) are already matched** in `research/byte-windows.json`. Over **80.3% (`42.48 MB` / `33,375` FDEs)** of all remaining unmatched FDE bytes reside in Rust functions carrying `rust_eh_personality` landing pads (`CIE @0x39672c`).

### 2. `.data.rel.ro` vtable & pointer-table structure (`964,136` bytes)

- **Relocated pointer slots:** `51,345` `R_X86_64_RELATIVE` + `922` `R_X86_64_64` (2 additional `R_X86_64_64` reside in `.data`, including `__gxx_personality_v0` at `0x64fee68`).
- **100% FDE-entry alignment:** All **28,236 / 28,236** `R_X86_64_RELATIVE` pointers from `.data.rel.ro` into `.text` land on exact `.eh_frame` FDE start VAs (`0` mid-FDE, `0` outside FDEs), referencing **13,973** unique FDEs (`8,495` matched in snapshot including `2,020` first-party; **5,478** unmatched).
  - By CIE: `23,800` `CIE @0x0`, `2,735` Rust `CIE @0x39672c`, `1,701` C++ `CIE @0x730230`.
- **Rust trait-object vtables:** **1,639** candidate Rust trait vtables matching `[drop_in_place_fn_ptr (.text FDE), size, align_pow2, method_0..]` (>=1 method), spanning **6,269** `.text` function-pointer slots.
- **C++ RTTI & abstract vtables:** **720** C++ RTTI descriptors (`404` `__si_class_type_info`, `297` `__class_type_info`, `11` `__vmi_class_type_info`, `4` `__pointer_type_info`, `4` `__function_type_info`) + **181** `__cxa_pure_virtual` slots.

### 3. `.init_array` global constructors (`168` / `168` = 100%)

- `167` exact FDE starts (`150` `CIE @0x0` + `17` C++ `CIE @0x730230` `__gxx_personality_v0` + `0` Rust `CIE @0x39672c`) + `1` CRT entry (`frame_dummy`, outside FDE table).

### 4. `.dynsym` undefined imports by `VERNEED` shared library (`508` / `508` = 100%)

| Shared library | Undefined `.dynsym` imports |
| --- | ---: |
| `libc.so.6` | 255 |
| `libstdc++.so.6` | 165 |
| `libssl.so.3` | 30 |
| `libcrypto.so.3` | 28 |
| `libgcc_s.so.1` | 14 |
| `unversioned` | 10 |
| `libm.so.6` | 5 |
| `ld-linux-x86-64.so.2` | 1 |
| **Total** | **508** |

## Controls and limits

1. Pure-Python parser ([relro_unwind_audit.py](relro_unwind_audit.py)) authenticates `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) in place without executing the captured binary.
2. **Negative & corruption controls** (`relro_unwind_audit.py --self-test` and `tests/test_audit_i8595_relro_vtable_unwind_115.py`): rejects LSDA pointer escaping `.gcc_except_table`, duplicate LSDA collision, mid-FDE `.data.rel.ro -> .text` pointer, altered Rust personality target, altered C++ personality target, and altered `.init_array` count (6/6 fail closed).
3. **Limits:** Rust trait-vtable detection (`1,639` candidates) is a structural layout scan (`[drop, size, align_pow2, method_0..]`) and excludes zero-method marker-trait vtables; it classifies `.data.rel.ro` layout without claiming semantic trait names or closing component `identity` gates.

## Offline replay

```bash
p=research/work-items/RE-002-i3929-release-relro-vtable-unwind-audit
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/relro_unwind_audit.py" --self-test
python3 -m unittest -v tests/test_audit_i8595_relro_vtable_unwind_115.py
```

Raw replay output is preserved in [offline.log](offline.log).
