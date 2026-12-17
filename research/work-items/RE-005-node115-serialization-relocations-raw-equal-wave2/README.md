# RE-005 · Blinded zero-peeking relocation placement for 72 node #115 serialization windows (Wave 2)

- **Component:** `serialization` (acceptance issue #3907, audit #3929; identity gate stays open pending remaining FDEs and audited denominator closure)
- **Target:** Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed as data, never executed)
- **Claim status:** Observation (structural zero-peeking relocation placement upgrading **72** previously normalized-only `serialization` windows — **`28,961 B`** total — to **100.00% raw-equal** against node `#115`). No new code window is invented and no gate is flipped.

## Structural Zero-Peeking Guarantee (`BlindedElfResolver`)

Before any relocation resolver executes, `rebuild.py` constructs a **blinded copy** of `artifacts/node/115/hl-node` in which every byte of every registered `serialization` `.text` window is overwritten with `0xCC`, and `BlindedElfResolver.__init__` asserts that every byte in every blinded range equals `0xCC`. It is therefore structurally impossible for any resolver to read a single displacement byte from any measured window.

Every relocation in `specs.json` carries ONLY a semantic lookup rule (never a target VA or displacement):

| Resolver kind | Count | Zero-peeking basis |
| --- | ---: | --- |
| `text` | 166 | Registered window ID start in `research/byte-windows.json` |
| `got_unique` | 57 | Unique (`count == 1`) `.got` `R_X86_64_RELATIVE` slot matching a registered window start |
| `drr_loc_nearest_outside` | 35 | `.data.rel.ro` `core::panic::Location(file, line, col)` chosen by nearest outside `LEA` in blinded `.text` |
| `got_sym` | 4 | Unique `.got` `R_X86_64_GLOB_DAT` slot (`memcpy`) |
| `got_next8` | 4 | `got_unique(0x58225c0) + 8` verified via `.rela.dyn` addend `== 0x5822700` |
| `plt` | 2 | Unique `.rela.plt` symbol `_Unwind_Resume` → `.plt` stub `0x63f0a50` |
| `rodata_pic_jt` | 2 | Unique 4-B-aligned `.rodata` PIC jump table (`0x5fdc8c`, `0x928918`) matching compiled CFG arm offsets `[76, 129, 106, 208]` (also establishes 100% byte-exact `.rodata` jump-table identity) |
| `got_nearest_outside` | 1 | `.got` `R_X86_64_RELATIVE` slot for `0x1689590` chosen by nearest outside caller in blinded `.text` |
| `rodata_unique` | 1 | Unique (`count == 1`) intrinsic `.rodata` literal `\x12invalid time secs=\xc0\x07 nsecs=\xc0\x00` (`0x448063`) |
| **Total placed** | **272** | **67 windows (`28,526 B`) = 100.00% raw-equal (`0` diffs)** |

In addition, **5** consolidation windows (`0x2cd7960`, `0x2cd7ca0`, `0x2cd7d20`, `0x5821430`, `0x5822700`, **`435 B`**) already had `0` relocations and `source.body_sha256 == target_body_sha256`; removing their empty `relocations` pointers promotes them to raw-equal as well (**72 windows / 28,961 B total**).

## Controls (`--self-test`)

All 4 negative controls are rejected:
1. Unblinding a single byte inside a measured window (`BlindedElfResolver` rejects with `AssertionError`).
2. Substituting a wrong relocation target (`build_and_verify` rejects raw-equal check).
3. Flipping 1 bit in target `.text` inside a placed window (`build_and_verify` rejects raw-equal check).
4. Querying a non-unique `.rodata` literal (`b"Round"`) (`resolve_rodata_unique` rejects with `ValueError`).

## Reproduce

```sh
p=research/work-items/RE-005-node115-serialization-relocations-raw-equal-wave2
PYTHONDONTWRITEBYTECODE=1 python3 $p/rebuild.py --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_serialization_relocations_raw_equal_wave2_115 -v
(cd $p && shasum -a 256 -c MANIFEST.sha256)
```
