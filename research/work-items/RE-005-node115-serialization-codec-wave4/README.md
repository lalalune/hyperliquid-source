# RE-005: Node #115 `serialization` Codec Wave 4 (`0x26e5710`, `0x4fb5ce0`, `0x5822c50`)

- **Target:** `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Component:** `serialization` (issue #3907, audit #3929)
- **Toolchain:** `rustc 1.95.0 (59807616e 2026-04-14)`, `--edition=2021`, `-Copt-level=3`, `-Coverflow-checks=yes`, `-Clto=thin`, **0 external crates / 0 `crates.io` registry entries** (uses zero-dependency `harness/jem_shim.rs` matching `tikv-jemallocator` 0.6.0 `GlobalAlloc` call shape)
- **Scope:** Three previously unregistered first-party `#115` `.eh_frame` FDEs (**1,955 B**, **0 non-relocation diffs**, **29 relocations**, **6/6 negative controls rejected**):
  1. `0x26e5710..0x26e58d8` (**456 B**, 4 relocs): `<(NodeIp, PeerConnectionStatus) as Decode>::decode` (CGU-1 twin of `0x5aaa460`, compiled at 4 CGUs with `v0` mangling and `jem_shim`).
  2. `0x4fb5ce0..0x4fb5fa2` (**706 B**, 13 relocs): `<&EnumTwoArcs as Encode>::encode::<VecEnc>` (`VecWriter` twin of `0x4fb5ae0`, compiled at 4 CGUs with `v0` mangling).
  3. `0x5822c50..0x5822f69` (**793 B**, 12 relocs): `encode_to_vec_ref::<Arc<MainBox>>` (two-pass `SizeWriter` + `Vec::with_capacity` + `VecWriter` wrapper compiled at default 16 CGUs with legacy mangling and `jem_shim`).

## Verification

```sh
python3 research/work-items/RE-005-node115-serialization-codec-wave4/rebuild.py --check
python3 research/work-items/RE-005-node115-serialization-codec-wave4/rebuild.py --rebuild
python3 research/work-items/RE-005-node115-serialization-codec-wave4/rebuild.py --negatives
python3 -m unittest tests/test_serialization_codec_wave4_115.py
```

Bodies remain unlinked; call targets, `.rodata`/`.data.rel.ro` operands, and `.got` slots are read from target `#115` and checked against `.eh_frame`/section bounds without placement. The captured binary is parsed statically only and never executed.
