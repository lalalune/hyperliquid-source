# RE-015 · Node #115 `global_constants` CGU unwind identity

- **Component / Issue**: `constants`, Refs #3909 (identity gate, unwind part)
- **Target**: `hl-node` #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Build compared**: the single harness build of [RE-015-node115-constants-cgu-data-identity](../RE-015-node115-constants-cgu-data-identity/) (rustc 1.95.0 ThinLTO; `verify.py --rebuild` rebuilds it).
- **Method**: static ELF comparison; the captured node binary is never executed.

## Result

| Item | Node #115 | Result |
|---|---|---|
| FDE pairs (40 CGU FDEs + `0x5c56920`, `0x1778c60`, `0x5ca5610`, `0x5ca7ea0`) | 44 | 44/44 equal `pc_range` and augmentation length |
| CFA programs | 44 | **43 byte-equal**; 1 equal except trailing `DW_CFA_nop` padding |
| LSDAs (`.gcc_except_table`: header, call sites, actions, type table) | 19 (538 B) | **19/19 byte-equal**; LSDA presence agrees for all 44 |
| CIEs | `0x103d604` (zPLR), `0xca6ed8` (zR) | 2/2 byte-equal outside the personality pcrel field |
| Personality | `DW.ref.rust_eh_personality` `0x64efa28` to `0x5cad7b0` | 1,439 B body relocation-qualified (1,395 raw-equal) |

Call-site, landing-pad and action offsets are relative to the function start or the LSDA, so byte equality is a strict check. The only pointer-valued fields (FDE `pc_begin`, LSDA pointer, CIE pointer and personality pointer) are position-dependent pcrel fields. They are checked through the window pairing, not compared raw.

## Residual (normalized, not hidden)

- `0x1774dd0` (`drop_in_place` with jemalloc `sdallocx`): the node FDE `0x1081264` has length `0x30`; ours has `0x2c`. The CFA programs are identical, and the node record carries 6 trailing zero bytes (`DW_CFA_nop`) where ours carries 2. Unwind semantics are identical. Why the original object padded this record by 4 more bytes is **unknown**. It may come from a different record position inside the original object .eh_frame, for example FDEs of functions that gc-sections later removed.

## Layout gap observed (not part of this packet equality claim)

The record order shows that the harness does not reproduce the node function **order** inside the CGU, although every body matches:
- The node keeps `0x1774bf0`, `0x1774c60`, `0x1774c80` and `0x17785b0` in the CGU run. The harness emits them in an earlier, separate region.
- The node orders `VariantNotFound::fmt` (`0x1774e40`) before `AwsName::fmt` (`0x1774e60`); the harness swaps them.
- The node orders `0x17780c0`, `0x1778270` and `0x17782e0` before `0x17783e0` and `0x17785f0`; the harness places them after `StaticConfig::new`.

These are source-order and partition leads for the next unit. Until they are resolved, text layout identity of the CGU stays open.

## Reproduce

```sh
python3 research/work-items/RE-015-node115-constants-cgu-unwind-identity/verify.py
python3 research/work-items/RE-015-node115-constants-cgu-unwind-identity/verify.py --rebuild
python3 -m unittest tests.test_constants_cgu_unwind_identity_115 -v
(cd research/work-items/RE-015-node115-constants-cgu-unwind-identity && sha256sum -c MANIFEST.sha256)
```
