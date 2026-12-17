# RE-005: node #115 serialization codec Wave 6 (`GossipRpcResponse`, `CommitProof`, `BlockWire` decoders)

Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Clean-room `rustc 1.95.0` (`-C opt-level=3 -C overflow-checks=yes -C lto=thin -C symbol-mangling-version=v0`, zero external crates / zero `crates.io` deps) relocation-qualified reconstruction of three first-party `serialization` decoders totaling **2,879 bytes** (`2,693 / 2,879` raw-equal bytes, `49` verified relocations, `0` non-relocation byte diffs):

| Target FDE | Size | Raw-equal | Relocs | Reconstructed decoder |
| --- | ---: | ---: | ---: | --- |
| `0x5aac7c0..0x5aacc22` | 1,122 B | 1,024 / 1,122 B | 25 | `<GossipRpcResponse as Decode>::decode` (`ClientBlocks(Result<Vec<Unverified<ClientBlock>>, ClientBlocksError>)`, `Peers(Wrap<PeerMap>)`, `Status(Option<GossipStatus>)`) |
| `0x4fbb010..0x4fbb2f7` | 743 B | 706 / 743 B | 10 | `<CommitProof as Decode>::decode` (`Signed<BlockHeader, BlockSignature>` with field-by-field `BlockSignature` rebuild + `Qc`) |
| `0x4fb7760..0x4fb7b56` | 1,014 B | 963 / 1,014 B | 14 | `<BlockWire as Decode>::decode` (`Signed<BlockHeader, BlockSignature>` + `Option<CommitProof>`) |

## Key binary-backed findings

- `GossipRpcResponse::decode` (`0x5aac7c0`) uses cross-crate generic `Wrap<PeerMap>` (LLVM ThinLTO-inlined rather than MIR-inlined) plus non-`#[inline]` `Option::decode` and `Result::decode`, reproducing the exact `sub rsp, 0x70` stack frame and `cmp BYTE PTR [rsp], 0` ordering at `0x5aac911`.
- `CommitProof::decode` (`0x4fbb010`) and `BlockWire::decode` (`0x4fb7760`) both embed `Signed<BlockHeader, BlockSignature>` from a sibling crate (`signed_wrap`, ThinLTO-inlined) and rebuild `BlockSignature` field-by-field (`{ r: x.r, s: x.s, v: x.v }`) from the 72-byte `RawSignature` decoded at `0x5821020`, reproducing the exact `sub rsp, 0x498` / `sub rsp, 0x5e8` frames, `0x108`/`0x148`/`0x178` copies, `0x68`-byte `Qc` (`Map`-backed votes), `0x130`-byte `BlockHeader`, and `0x358`-byte `BlockWire`.

## Verification

```bash
python3 research/work-items/RE-005-node115-serialization-codec-wave6/rebuild.py --check
python3 research/work-items/RE-005-node115-serialization-codec-wave6/rebuild.py --rebuild
python3 research/work-items/RE-005-node115-serialization-codec-wave6/rebuild.py --negatives
python3 -m unittest tests/test_serialization_codec_wave6_115.py
```

All bodies remain unlinked object `.text` sections; relocation slots are verified against `.eh_frame`, `.rodata`, `.data.rel.ro`, `.text`, `.plt`, and `.got` bounds and are not placed. The captured binary is parsed statically and never executed.
