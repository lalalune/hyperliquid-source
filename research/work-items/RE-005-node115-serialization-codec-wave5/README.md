# RE-005: Node #115 `serialization` Codec Wave 5 (`0x4de6210`, `0x2ceaf00`, `0x2ce1730`, `0x5aabd20`)

- **Target:** `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Component:** `serialization` (issue #3907, audit #3929)
- **Toolchain:** `rustc 1.95.0 (59807616e 2026-04-14)`, `--edition=2021`, `-Copt-level=3`, `-Coverflow-checks=yes`, `-Clto=thin`, `-Csymbol-mangling-version=v0`, **0 external crates / 0 `crates.io` registry entries** (`#![forbid(unsafe_code)]` clean-room harnesses + zero-dependency `harness/jem_shim.rs`)
- **Scope:** Four previously unregistered first-party `#115` `.eh_frame` FDEs (**2,723 B**, **0 non-relocation diffs**, **38 relocations**, **7/7 negative controls rejected**):
  1. `0x4de6210..0x4de6467` (**599 B**, 8 relocs): `<Map<NodeIp, PeerConnectionStatus> as Decode>::decode` (`Vec` decode + `sort_by` + `dedup_by` swap + `<= 64` `VecDeque::shrink_to_fit` vs `> 64` `BTreeMap`, with `types_map.rs` hosting cross-CGU `driftsort_main` via `GOTPCREL`).
  2. `0x2ceaf00..0x2ceb298` (**920 B**, 14 relocs): `<AbciStreamGreeting as Decode>::decode` (6-variant enum with `Kind0 { blob: Vec<u8>, at_98: u64, hash: GreetingHash }`, `Kind1 { a: u64, pair: (u64, u64) }`, `Kind2..Kind5`).
  3. `0x2ce1730..0x2ce198a` (**602 B**, 8 relocs): `<GossipStatus as Decode>::decode` CGU-1 (`{ a: u64, b: u64, p: (u64, u64), round: Option<l1::node_types::round::Round> }`).
  4. `0x5aabd20..0x5aabf7a` (**602 B**, 8 relocs): `<GossipStatus as Decode>::decode` CGU-2 twin.

## Verification

```sh
python3 research/work-items/RE-005-node115-serialization-codec-wave5/rebuild.py --check
python3 research/work-items/RE-005-node115-serialization-codec-wave5/rebuild.py --rebuild
python3 research/work-items/RE-005-node115-serialization-codec-wave5/rebuild.py --negatives
python3 -m unittest tests/test_serialization_codec_wave5_115.py
```

Bodies remain unlinked; call targets, `.text`/`.rodata`/`.data.rel.ro` operands, and `.got` slots are read from target `#115` and checked against `.eh_frame`/section bounds without placement. The captured binary is parsed statically only and never executed.
