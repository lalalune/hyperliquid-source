RE-004 (#3913): fee rmp-serde serializers into an owned Vec<u8> (3 windows, 2394 B relocation-qualified)
=====================================================================================================

Status: matches (relocation-qualified) for three new #115 windows. No gate flip.

Observations (offline.log)
- 0x5495e50 (787 B), 0x54961f0 (836 B) and 0x5496ff0 (771 B) are FDEs next to the earlier fee rmp
  serializers (0x5495d30 MakerFractionTier, 0x5496770 VipFees, 0x54975d0 StakeDiscountTier). Their key
  strings are written as inline immediates/rodata loads, the Vec writes are inlined, the serializer is
  read at +0x0 (Vec cap), +0x8 (ptr), +0x10 (len) and the struct-map flag at +0x1b.
- harness/ (copied from RE-004-node115-stake-discount-tier-rmp) adds ser_rmp_owned, which serializes
  MakerFractionTier, VipFees and StakeDiscountTier through rmp_serde::Serializer<Vec<u8>> (owned writer,
  with_struct_map). Built with rustc 1.95.0, ThinLTO, the three resulting Serialize monos are
  relocation-qualified equal to the three windows: raw-equal 756/787, 790/836 and 744/771; every other
  byte is a relocation field. Two builds give the same bodies.
- Each relocation field is bound: data references must point at #115 bytes equal to the referenced
  object constant (key strings, the FeeRateMapSerde name); calls must land on the pinned destinations
  0x5963a10 (RawVecInner::reserve::do_reserve_and_handle, 142 B, same size as the rebuilt helper),
  0x57cfd20 (rmp write_uint) and 0x52f6ef0 (serialize_newtype_struct for FeeRateMapSerde). Every one-bit
  change of each window is rejected.
- Negative control: with a borrowed writer (Serializer<&mut Vec<u8>>) in ser_rmp_owned, no rebuilt
  body is reproduced (sizes in offline.log).

Not claimed / unknowns
- The callees are not reproduced: in this harness write_uint and the FeeRateMapSerde
  serialize_newtype_struct mono have different sizes (926 B, 606 B) than 0x57cfd20 (901 B) and
  0x52f6ef0 (772 B). Only the three window bodies are credited.
- Twins (same size, relocation-equal) at 0x36a3440, 0x2764870, 0x36a38a0, 0x2764c10, 0x36a4b50 and
  0x2766180 call other function copies (verify.py prints the callee VAs), so they are not credited
  (audit rule h).
- Where #115 builds an owned rmp Serializer<Vec<u8>> for these types (call site) is not identified.

Reproduce: python3 verify.py (replay), python3 verify.py --build (rebuild + negative control; needs the
crates of harness/Cargo.lock in the cargo cache). Overlap check: python3 tools/byte_window_overlaps.py
from the repository root printed nothing after registration (research/byte-windows/fp-fees.json).
