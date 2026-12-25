# iter::try_process into Result<L1Map<u64, one-byte value>, Error> at node 115 0x2784600 (partial)

- Target: Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
- Component: action-wire (owner from the one direct caller), dependency rust-core (core::iter::adapters::try_process
  instantiated by first-party code); found on the consensus part list (3926, address proximity only).
- probe.rs is RE-001-node115-base-l1map-from-iter's probe plus the stand-ins below; verify.py is RE-001-i3919-l1map-from-iter-more's
  verify.py with one change: the probe is built as one binary crate (see Build devices).

## Result (offline.log)

One complete #115 FDE, 0x2784600..0x278473b, 315 bytes. The probe's try_process instance has the same length and equals #115
outside its 6 relocation fields: 291 / 291 compared bytes. All 291 single-byte flips and a one-byte shift of the target are
rejected; two builds agree. Not raw-equal: the probe is not linked at node addresses. One new window.

## Observations

- The 0x50-byte source iterator is copied into a GenericShunt next to a pointer to the residual slot (88 bytes in all), and
  L1Map::from_iter 0x2cfda80 (registered, L1Map<u64, bool> with an 88-byte iterator) collects it.
- The residual and the result use the error's u16 tag at offset 0: 0x1a2 means no residual, and Ok in the result.
  The error is 0x70 bytes, 16-byte aligned; its drop glue is 0x277e390 (registered as an exact copy of the shared Error drop 0x50f0280).
- On a residual the collected L1Map is dropped: BTreeMap drop 0x246f370 for the tree form (capacity niche 0x8000000000000000),
  sdallocx of capacity * 16 for the VecDeque form, so rows are 16 bytes.
- Direct caller: 0x28fb061 in 0x28faf90 (Direct Action payload serializer, action-wire part lists).
- rebuilt_callee_differs 3: the probe's own from_iter, BTreeMap drop and error drop are stand-ins and differ from #115 there; only
  this function is claimed.

## Stand-ins (probe.rs, end of file)

- Error: an enum with 418 variants (first free tag value 0x1a2); K0(u128, Droppy<10>) gives size 0x70 and 16-byte alignment,
  K1(u16) keeps the tag a u16 (with only 16-byte-aligned payloads rustc widens the tag), K2..K6 carry Droppy payloads so the
  error's drop glue stays out of line.
- Wide<T>: a ten-word opaque iterator holding a reference, so GenericShunt keeps the iterator before the residual pointer.
- Flag(bool): the row value, so this from_iter instance does not share a legacy symbol name with the probe's L1Map<u64, bool> one.

## Build devices

- One binary crate: built as the rlib of the source packets, every L1Map::from_iter instance is a GLOBAL DEFAULT symbol and the
  from_iter call (relocation field at +0x66) becomes a GOT call (one byte longer). Seen in trial builds outside this packet; not logged here.

## Reproduce

    python3 research/work-items/RE-008-i3926-action-wire-try-collect-l1map/verify.py            # rebuild twice, compare
    python3 research/work-items/RE-008-i3926-action-wire-try-collect-l1map/verify.py --static   # committed bytes only
