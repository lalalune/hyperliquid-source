# RE-002 #11389 / #11390: Four partial-window replacements (`0x29e9a40`, `0x29e9260`, `0x36e0eb0`, `0x3b6a760`)

- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Toolchain: `rustc 1.95.0 (59807616e 2026-04-14)`, `cargo 1.95.0 (f2d3ce0bd 2026-03-21)`, target `x86_64-unknown-linux-gnu`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `codegen-units = 16`, `RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"`.
- Dependencies (offline locked in `harness/Cargo.lock`): `tikv-jemallocator = "=0.6.0"`, `serde = "=1.0.228"`, `serde_core = "=1.0.228"`, `rmp-serde = "=1.3.0"`.
- Claim status: compiled relocation-qualified byte comparisons over complete `.eh_frame` `.text` FDEs; no component completion or whole-node gate is claimed. Captured binary is read only and never executed.

## Summary of resolved partial windows

| FDE Extent | Bytes | Raw Equal | Non-Reloc Equal | Relocs | Attribution | Replaces |
| --- | ---: | ---: | ---: | ---: | --- | --- |
| `0x29e9a40..0x29e9aa0` | 96 | 80/96 | 80/80 | 4 | `info-api` / `rust-core` | `node115-i3929-hse2-29e9a40` (4 -> 0 diffs) |
| `0x29e9260..0x29e930d` | 173 | 149/173 | 149/149 | 6 | `info-api` / `rust-core` | `node115-i3929-hse2-29e9260` (8 -> 0 diffs) |
| `0x36e0eb0..0x36e0f1a` | 106 | 90/106 | 90/90 | 4 | `foundation` / `rust-core` | `node115-i3929-hse2-36e0eb0` (8 -> 0 diffs) |
| `0x3b6a760..0x3b6a7d8` | 120 | 101/120 | 100/100 | 5 | `action-wire` / `vendored-crates` | `node115-i3929-hse3-3b6a760` (5 -> 0 diffs) |

Total: **4 windows, 495 bytes**, **420/495 raw-equal**, **419/419 non-relocation bytes equal (0 differences)**, **19/19 relocations bound**. Two fresh clean builds produce identical `bodies.bin` (`b1f0905322e74d15fbbd67fd46b914b41335a91d0282b2363bd88aacf3305c27`).

## Observations vs inferences and unknowns

1. **`0x29e9a40..0x29e9aa0` (96 B, replaces `node115-i3929-hse2-29e9a40`)**:
   - *Observation*: The prior `hse2` candidate matched `revm_context_interface::local::FrameStack<EthFrame>` with element stride `0x218` (536 B), leaving 4 non-relocation diffs where `#115` multiplies capacity by `0xe0` (224 B) on both normal and unwind paths and calls `0x2324ec0` on `rdi+0x10`. Direct caller is `0x2a59830` (`info-api`, `validatorL1Votes` read closure).
   - *Reconstruction & unknowns*: `ArcLike224` (16-byte header + `Vec<Elem224>`, `sizeof(Elem224) == 0xe0`) with multiple `Vec<Elem224>` users keeps `<Vec<Elem224> as Drop>::drop` out of line while inlining `RawVec::drop`. The exact Rust field names of the 224-byte `validatorL1Votes` row type are representative, not proven by this drop glue alone.
2. **`0x29e9260..0x29e930d` (173 B, replaces `node115-i3929-hse2-29e9260`)**:
   - *Observation*: The prior `hse2` candidate matched `tokio::loom::std::parking_lot::Mutex<Vec<_>>` with `Vec` at `+0x08` and stride `8`, leaving 8 non-relocation diffs where `#115` reads `cap/ptr/len` at `+0x10/+0x18/+0x20`, advances by `0x40` (64 B), shifts capacity by `6` (`shl rsi, 6`), and calls registered element drop `0x230dec0` (`node115-p03drop-230dec0`). Direct caller is `0x2a36bc0` (`info-api`, `allPerpMetas` read closure).
   - *Reconstruction & unknowns*: `ArcLike64` (16-byte header + `Vec<Elem64>`, `sizeof(Elem64) == 0x40` with out-of-line `Drop`) reproduces all 149/149 non-relocation bytes. The exact field names of the 64-byte element type are not established here.
3. **`0x36e0eb0..0x36e0f1a` (106 B, replaces `node115-i3929-hse2-36e0eb0`)**:
   - *Observation*: The prior `hse2` candidate matched `regex_automata::util::sparse_set::SparseSets` (4-byte elements `shl rsi, 2` at offsets `+0x00, +0x18, +0x38, +0x50`), leaving 8 non-relocation diffs where `#115` drops four contiguous 8-byte-element `Vec`s (`shl rsi, 3`) at offsets `+0x00, +0x18, +0x30, +0x48`.
   - *Reconstruction & unknowns*: `FourVecU64` reproduces all 90/90 non-relocation bytes. Callers at `0x36a315f` / `0x36a31f2` are currently unregistered, so the owning struct name remains unknown and attribution stays `foundation / rust-core`.
4. **`0x3b6a760..0x3b6a7d8` (120 B, replaces `node115-i3929-hse3-3b6a760`)**:
   - *Observation*: The prior `hse3` candidate matched `serde_core::de::Visitor::visit_i8` (`movsx rax, dl`, `Unexpected::Signed` tag 2, `self` in `rsi`), leaving 5 non-relocation diffs where `#115` executes `movzx eax, sil`, stores `Unexpected::Unsigned` tag 1, stores `&visitor` from `rdx`, and calls `<rmp_serde::decode::Error as serde_core::de::Error>::custom` (`0x3046740`). Direct caller is `0x36bd1f0` (`action-wire`, `Deserialize for Action`, which constructs a 32-byte `TaggedContentVisitor` at `[rsp+0x138]` and passes it in `rdx`).
   - *Reconstruction & unknowns*: `<ByteDe as serde_core::de::Deserializer>::deserialize_any::<Vis32>` reproduces all 100/100 non-relocation bytes, matching the exact calling convention and 5 relocations (`0x6472b48` vtable, `0x64dfed0` GOT `Unexpected::fmt`, `0x452a050` `<&dyn Expected as Display>::fmt`, `0x44f07a` format pieces, `0x3046740` `Error::custom`).

## Reproduction and verification

```sh
make fde-index
python3 research/work-items/RE-002-i11389-partial-drops-and-u8-de/verify.py
python3 -m unittest -v tests/test_i11389_partial_drops_and_u8_de_115.py
(cd research/work-items/RE-002-i11389-partial-drops-and-u8-de && sha256sum -c MANIFEST.sha256)
```

All four replaced `node115-i3929-hse*` records are preserved verbatim under `prior_candidate` in `research/byte-windows.json` and checked by `verify.py` to confirm they remain non-qualified.

## Rebase Note (origin/main)

`0x3b6a760..0x3b6a7d8` (`node115-i3929-hse3-3b6a760`) was independently updated on `origin/main` by `RE-002-node115-harness-rematch-07/census.json`. This packet leaves that row untouched in `research/byte-windows.json` and retains our independent 0-diff compiled body as a verified cross-check (`registry_action: cross_check_only`), while updating the 3 still-open `hse2` rows (`0x29e9a40`, `0x29e9260`, `0x36e0eb0`, 375 B total).
