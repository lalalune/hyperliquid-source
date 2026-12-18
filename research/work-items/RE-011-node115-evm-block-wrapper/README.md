# RE-011-node115-evm-block-wrapper

The MessagePack writer of the EVM block wrapper `EvmBlock` (`enum EvmBlock { Reth115(SealedBlock) }`) in node #115,
rebuilt from Rust source with the recorded toolchain (rustc 1.95.0, opt-level 3, overflow checks, ThinLTO) and compared
with #115. #115 has three copies of the same code (one per crate that instantiates it; their callees are each crate's own
rmp instances).

| start | bytes | raw-equal | serializer |
|---|---|---|---|
| 0x22eb000 | 253 | 212 | rmp_serde `Serializer<&mut FallibleWriter>` |
| 0x4212b50 | 253 | 210 | rmp_serde `Serializer<&mut FallibleWriter>` |
| 0x5af7a60 | 253 | 214 | rmp_serde `Serializer<&mut FallibleWriter>` |

3 newly registered windows, 759 bytes, 636 raw-equal (the other bytes are relocated operands, checked by `operand_check`).
All three are the same compiled body (`body_sha256` f07fcfc8...). Per-window data: `census.json`; commands and output:
`offline.log`.

## What #115 shows (observations)
- The body clones the block (direct call), converts the clone by value with a GOT call to a non-generic function of another
  crate (0x176b890 for 0x5af7a60), then writes `fixmap(1)`, the key `Reth115` and calls the wire type's serializer
  out of line. So `EvmBlock` is serialized through a wire type (`Wire::from(self.clone()).serialize(s)`, the
  `serde(into = ...)` pattern), not by a derived newtype-variant writer that serializes `SealedBlock` in place.
- Frame layout: wire value 0x368 bytes at rsp (a `Bytes` at +0x40, an out-of-line-dropped body of 0x48 bytes at +0x320),
  cloned block 0x378 bytes at rsp+0x368.
- The `Bytes` drop passes `&mut AtomicPtr` to the vtable (`lea rdi`): bytes **1.11.1**, not 1.12 (which passes the
  pointer value). The harness pins bytes 1.11.1 in `Cargo.lock`.
- The clone is a direct call, so in #115 it is a local (generic) instance, not a cross-crate symbol.

## Harness
A copy of the `RE-011-node115-evm-block-writers` harness with three changes (full diff in `offline.log`): `HeaderWire` and
`SealedBlockWire` get the #115 layout (`repr(C)`, `Bytes` at +0x40, 0x320 + 0x48 bytes), `EvmBlock::clone` goes through
a generic `#[inline(never)]` helper (a local instance, called directly as in #115), and bytes is pinned to 1.11.1.

## Stand-ins (not credited)
`NodeBlock`, `HeaderWire`, `BodyWire`, `SealedBlockWire` and the conversion are layout-sized stand-ins for the reth/alloy
block types. The clone (0x5ba73c0), the conversion (0x176b890) and the wire writer (0x5b60fa0) are not rebuilt here; the
registered windows cover only the `EvmBlock` writer itself, whose calls to them are relocated operands. Only `EvmBlock`
writers whose #115 body loads the key `Reth115` are credited (`plan.json`, `run.py` `attribution`).
