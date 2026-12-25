RE-002 node #115: funding distribution record flattening (Vec<Record>::from_iter over FlatMap<IntoIter<Settlement>, Vec<Record>>)

Result: two node #115 functions equal the Rust 1.95.0 ThinLTO build of this packet outside their relocation
fields, each over one complete .eh_frame FDE: 0x3d6fbe0..0x3d6ff82 (930 bytes, Vec<Record>::from_iter through
SpecFromIterNested) and 0x3d73d00..0x3d73f14 (532 bytes, the FlatMap::next it calls three times). That is 2 windows,
1,462 bytes, 16 relocation fields. Every operand resolves consistently (records.json): the step 0x3d73d00, the
FlatMap drop 0x3d8e4e0, RawVec reserve 0x43bd910, the allocation-error handler slot 0x64df498, jemalloc slots
0x64df480 (malloc) and 0x64df4a0 (sdallocx) and _Unwind_Resume.

Observations (offline.log, records.json)
- 0x4477457 in 0x44770f0..0x4477927 calls 0x3d6fbe0 with a FlatMap built on the stack: vec::IntoIter
  (buf, ptr, cap, end) at +0x168 and both inner iterators None (+0x188, +0x1a8 zeroed).
- Outer element: 80 bytes. Its Vec<72-byte element> is at +0x00, and the Option<Settlement> niche is the value 2 in
  the u64 at +0x20 (cmpq $0x2,0x20). The caller reads +0x18 as the signed payment total and +0x20 tag, +0x28,
  +0x30, +0x38 (20 bytes) as the largest candidate, which is RE-010-node115-exchange-funding observation 4.
- Inner element: 72 bytes, Option<Record> niche is zero in the u32 at +0x3c (NonZeroU32 date word of Timestamp).
  No element drop is called: only the buffers are freed (size cap*72, cap*80).
- Control (offline.log): with the default Rust layout of Settlement (repr(C) removed), rustc puts Option<Largest>
  first (+0x00) and the Vec at +0x30; FlatMap::next then differs from 0x3d73d00 in 21 bytes outside relocations,
  while from_iter 0x3d6fbe0 (which only moves whole elements) still equals the node.

Inferences
- Owner: the only caller 0x44770f0 is the exchange funding distribution (src/exchange/src/funding_settlement.rs,
  RE-010-node115-exchange-funding), so the windows are registered under exchange, from_iter 0x3d6fbe0 with dependency rust-alloc and
  FlatMap::next 0x3d73d00 (a core::iter item) with dependency rust-core. The
  code is standard-library generic code instantiated for the funding types. The function inventory that listed them
  under staking named the nearest windows, not the owner.
- The source shape is settlements.into_iter().flat_map(|s| s.records).collect::<Vec<Record>>().

Stand-ins and unknowns (not claimed as node #115 source)
- Types copy src/node115-funding-settlement-user (Record, Largest, Settlement, Timestamp). Their field names are
  that crate's, not recovered names.
- repr(C) on Settlement reproduces the node's field order (records, total_payment, largest). Which source
  construct gave node #115 that order is not established.
- bin main only feeds the function; codegen-units = 16 is the setting used, other unit counts were not swept.

Reproduce
  python3 -B research/work-items/RE-002-node115-alloc-p04-funding-record-flatten/rebuild.py            (replay from bodies.bin)
  python3 -B research/work-items/RE-002-node115-alloc-p04-funding-record-flatten/rebuild.py --build DIR (rebuild and compare)
  python3 -B research/work-items/RE-002-node115-alloc-p04-funding-record-flatten/offline.py DIR > offline.log
  python3 -B -m unittest tests.test_node115_alloc_p04_funding_record_flatten

The comparison reuses RE-001-node115-alt-l1map-rows/rebuild.py. Static only: nothing is executed from node #115.
