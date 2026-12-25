# RE-002 #11364 · Call-Site Exception Table Settlements (Wave 2)

- **Target**: Linux x86-64 `hl-node` #115 (`artifacts/node/115/hl-node`), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Toolchain**: `rustc 1.95.0 (59807616e 2026-04-14)` (LLVM 22.1.2) on Linux x86-64
- **Claim status**: observation (3 previously open `call-site-ranges` windows rebuilt offline and verified to full code + FDE + CIE + personality + LSDA equality against #115; 3 remaining open windows documented with negative/diagnostic measurements)
- **Scope**: clean supplement to `RE-002-i11364-callsite-windows` and `RE-002-i11364-build-variants` (neither prior packet is modified; no byte window or acceptance gate changes; captured binary is parsed statically only, never executed)

## Settled Windows (3 `call-site-ranges` -> `equal`)

| Start | Code B | Non-Reloc Eq | Relocs | FDE B | LSDA B | Record Digest | Mechanism Settled |
| --- | ---: | ---: | ---: | ---: | ---: | --- | --- |
| `0x18de720` | 6,235 | 5,887/5,887 | 87 | 84 | 189 | `893a8e0df4144889` | `RE-002-node115-deps-wave-alloy-serde@all64`: blocking LLVM's same-module `nounwind` inference on `rmp_serde::decode::any_num` preserves all 6,235 B of `any_inner` outside relocations and reproduces #115's exact 189-byte LSDA (pad `6205` at `+0x295`). |
| `0x3f303b0` | 127 | 103/103 | 6 | 60 | 16 | `88aa096df1e62af5` | `RE-002-node115-serde-family-b second+content@16`: adding a `#[serde(skip)]` zero-sized `UnwZst` field with an `#[inline(never)]` may-unwind `Drop` to `Annotation` preserves layout and all 127 B of `drop_in_place<Result<(Perp, Annotation), serde_json::Error>>` outside relocations while reproducing #115's exact 16-byte LSDA. |
| `0x5a4e770` | 132 | 108/108 | 6 | 72 | 12 | `9961f09b43719124` | `box376_or_arc` (zero-external-dep `jem_abi` + `mylib` `cgu=1`, `lto="thin"`): replacing user `impl Drop for UnwindDrop352` with compiler-generated `drop_in_place<Inner352>` (`Box<dyn Any>` fields) keeps `Inner352`'s drop `dso_local` (5-byte `e8` direct call) while `Arc<ArcPayloadC>::drop_slow` stays external (6-byte `ff 25` GOT tail jump) and is inferred `nounwind` in the same CGU, matching all 132 B and #115's exact 12-byte LSDA. |

## Remaining Open Diagnostics (Negative Results)

- **`0x5a4c620` (188 B, `EnumBoxArcVec`, Class 2)**: same-CGU `Arc::drop_slow` `nounwind` inference eliminates the spurious call-site row, but separating `<Vec<Elem432> as Drop>::drop` (`0x5b4db60`, 183 B) without causing LLVM to reload `vec.buf.cap` (`%r14`) remains open (`199 B` in `cgu=2` vs `188 B` in #115).
- **`0x38907e0` (394 B, `BTreeMap<Time, Vec<Withdrawal>>::from_iter`, `dex batch-9`)**: sweeping `-C llvm-args=-import-instr-limit` across `72..100` shows `72..85` preserve the exact 394 B code match with `call-site-ranges` (landing pad `371` retained on leaf `0x436df40` `insertion_sort_shift_left`), while `>= 90` alters inlining so the 394 B body is no longer emitted.
- **`0x1542210` (275 B, `BTreeMap<String, V72>::drop`, Class 3)**: both a compiler-generated 6-variant niche enum (`V72Enum`, matching callee `0x1538720`'s tag check) and a `Drop` struct (`D72`) reproduce all 275 B outside relocation fields and identical landing pads, but place the invoke begin label at `+0xbb` rather than #115's `+0xd1`.

## Reproduce & Verify

```sh
# Offline zero-compiler verification + 6 negative controls
python3 research/work-items/RE-002-i11364-callsite-settlements-w2/verify.py --self-test
python3 -m unittest tests.test_i11364_callsite_settlements_w2_115

# Full offline compiler rebuild of all 3 settled windows
python3 research/work-items/RE-002-i11364-callsite-settlements-w2/verify.py --rebuild --self-test
```
