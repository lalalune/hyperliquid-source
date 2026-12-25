RE-008-node115-l1map-row208-dedup
=================================

Scope: node #115 (sha256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301), shape f6e136b29e:
three byte-identical 1,002-B functions, 3,006 B in total.

| start | size | called by |
| --- | ---: | --- |
| 0x2318860 | 1002 | 0x2cfbc70, 0x2cfcda0 |
| 0x3d9a9c0 | 1002 | 0x3bcb1f0, 0x3bcbc80 |
| 0x5b2dd70 | 1002 | 0x4d55500, 0x4d55fa0 |

Observed (disassembly of #115)
- Each function is Vec::dedup_by over 0xd0-byte elements with a u64 key at +0. On an equal key it swaps the
  200-byte payloads (keep the later row) and drops the removed row inline: Vec<u64> (cap +0x38, ptr +0x40) and an
  Option<Vec<[u8; 32]>> (cap +0x60 with the 2^63 None niche, ptr +0x68), freed with _rjem_sdallocx through the GOT.
- Each caller is a 346-B L1Map::from_iter instance (collect, sort, this dedup, then BTreeMap for len > 64 or
  VecDeque otherwise), the pattern reconstructed in RE-008-node115-staking-identity-batch-25.

Reproduced
- harness/ (rustc 1.95.0, cargo release, codegen-units 8, thin LTO, tikv-jemallocator 0.6.0 in crate up) compiles
  Vec<(u64, Row208)>::dedup_by from L1Map::from_iter. verify.py --build: all 3 windows have every non-relocation
  byte equal (982 per window) and every relocation destination decoded (4 x _rjem_sdallocx, 1 x memcpy GOT slot).
- Negative controls (verify.py --controls): replacing the Vec<u64> field, using a plain Vec instead of the Option,
  or keeping the first row instead of swapping each lose all 3 windows.

Inferred / unknown
- Row208 is a layout-equivalent representative: the binary does not name the row type, so field names and the
  plain-data fields are ours. Only the offsets and the drop behaviour of the two heap fields are pinned.
- The callers sit in exchange, staking and risk code; the function is the rustc/alloc generic, so it is registered
  as component foundation with dependency rust-alloc (2026-12-23 owner fix: the compiled symbol is
  alloc::vec::Vec::dedup_by, an item defined in alloc; it was tagged rust-core before).
- The six 346-B from_iter callers (shape cb4d78b704) are NOT in this packet: this harness gives 333 B (cdylib) or
  340 B (rlib); #115 keeps two separate _Unwind_Resume tails where both builds merge them.

Commands: python3 -B verify.py [--build | --controls]; raw output in offline.log.
