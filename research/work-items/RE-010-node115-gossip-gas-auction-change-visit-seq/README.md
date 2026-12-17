RE-010-node115-gossip-gas-auction-change-visit-seq
==================================================

Status: partial. Three copies of one serde-derived visit_seq equal node #115 outside relocation
fields. This narrows the exchange part list of #3919; it closes no identity gate.

Target: Linux x86-64 hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Observations (verify.py; raw output in offline.log)
---------------------------------------------------

| FDE | Bytes | Direct caller in #115 | Caller window |
| --- | ---: | --- | --- |
| 0x1874520 | 271 | 0x1a12480 | MessagePack action reader family (0x1a12480) |
| 0x2ffbcc0 | 271 | 0x3355140 | MessagePack action reader family (0x3355140) |
| 0x48491c0 | 271 | 0x4a71960 | MessagePack action reader family (0x4a71960) |

- The harness is rebuilt twice (cargo, rustc 1.95.0, thin LTO, identical bodies). Of 813 bytes,
  705 are compared and equal; the rest are 27 relocation fields (9 per copy). Every 1-bit flip of
  a compared byte and every shift is rejected.
- Both element calls of each copy land on functions whose #115 bodies equal the rebuilt callees
  (rebuilt_callee_equals_destination: 6): 0x25d5340 / 0x28defb0 for the first copy, the default
  Visitor::visit_u8 of the two field types over serde U8Deserializer. The other fields are the
  invalid_length call (0x17fbb40 in the first copy), its visitor and Expected vtable data, the
  overflow panic and its Location.
- The callers (work tooling) are in turn called from the registered visit_enum of
  GossipPriorityGasAuctionChange (0x2885ad0 and its two copies, RE-008-alt-global-votes).
- main held no window on these extents; overlaps.py printed nothing after registration.

Inferences
----------

- The function is the derived visit_seq for the struct variant EnableAndRestart { n, p } of
  GossipPriorityGasAuctionChange (variants D = Disable, E = EnableAndRestart), reached when rmp-serde
  decodes the variant body from a msgpack bin value. The result layout fits: tags 0 and 1 come
  from the niche in p, 2 is Disable, 3 is Err.
- The first field n is a newtype over NonZeroU64. The earlier shape in
  RE-008-alt-exchange-book-multi (votes.rs) has Unvalidated<u64>; with u64 the copy of the error
  value is lowered differently and the body does not match (probe during this work, not rerun by
  this packet).
- Filed under foundation, with the registered visit_enum of the same type.

Unknowns and stand-ins
----------------------

- GasAuctionChangeParams is taken from the RE-008 shape; only its size, alignment and niche reach
  this function.
- Context: the harness also decodes eight small struct-variant enums (context! macro). Without
  them LLVM specialises serde invalid_length to one Expected vtable and drops a register load
  that #115 has. They are build context, not claims about #115 types.

Reproduction
------------

    python3 research/work-items/RE-010-node115-gossip-gas-auction-change-visit-seq/verify.py
    python3 research/work-items/RE-010-node115-gossip-gas-auction-change-visit-seq/verify.py --static
    python3 tools/run_tests.py --only test_gossip_gas_auction_change_visit_seq_115.py
