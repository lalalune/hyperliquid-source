# L1Map::from_iter: three more instances at node 115 0x4d54eb0, 0x4d56400, 0x4d56560 (partial)

- Target: Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
- Component: foundation (generic base/src/l1_map code); found on the exchange part list (3919)
- Extends RE-001-node115-base-l1map-from-iter (instances 0x4d541f0..0x4d563fc), whose probe this one copies.

## Result

probe.rs is that packet's probe plus two instances: instance!(addr_42_w20, ADDR_42_W20, 20, Address, [u8; 42])
and str_u64_tree, L1Map<&'static str, u64>::from_iter(BTreeMap<&'static str, u64>). Its from_iter bodies equal three
complete #115 FDEs outside the relocation fields: 1,131 bytes, 25 fields, 1,031 / 1,031 compared bytes. Every
single-byte flip and a one-byte shift of each target are rejected; two builds agree. Three new windows.
None is raw-equal: the probe is not linked at node addresses. offline.log has the commands and output.

| FDE | Bytes | Fields | Stand-in |
| --- | ---: | ---: | --- |
| 0x4d54eb0 | 392 | 8 | from_iter(BTreeMap<&str, u64>) |
| 0x4d56400 | 347 | 9 | from_iter(Words<20, (Address, [u8; 42])>) |
| 0x4d56560 | 392 | 8 | the 0x4d54eb0 body (see below) |

## Observations (verify.py, records.json)

- 0x4d54eb0 and 0x4d56560 have equal bytes outside their fields but different destinations for the collect
  (0x5b9f210 / 0x5b6fb70), the BTreeMap bulk build (0x5165150 / 0x51547a0) and driftsort_main (GOT 0x64eb260 ->
  0x4f3eef0 / GOT 0x64eb288 -> 0x4f3fa20); both call dedup_by 0x5b2d070 and insertion sort 0x53ea580. They are two
  instantiations with the same layout, and both windows use the one compiled body of str_u64_tree's from_iter.
- callee_equal is true for the probe's dedup_by, insertion sort and driftsort bodies in all three, and for the bulk
  build of both 24-byte instances: #115 has those same bodies at the destinations. The collect callees differ
  (the iterators are stand-ins), and so do the 62-byte bulk build and VecDeque shrink.
- 0x4d54eb0 builds the BTreeMap IntoIter (front and back handles from root, height, length) inline before the collect.

## Inferences

- 0x4d56400: rows are 62 bytes, align 1, with a 20-byte key compared as bytes. 0x5b2d310 is registered as a
  consensus Vec<([u8; 20], [u8; 42])>::dedup_by. Its only direct caller is 0x5a70a9b in 0x5a70660 (node-runtime
  by the owner table).
- 0x4d54eb0 / 0x4d56560: the source is a BTreeMap of 24-byte rows with a 16-byte str-like key turned into an L1Map.
  An earlier exchange-p02 note ties them to SlowAbciThreadPool::new (0x5649680); not rechecked here.

## Not established

- The real key, value and iterator types of all three.

## Reproduce

    python3 research/work-items/RE-001-i3919-l1map-from-iter-more/verify.py
    python3 research/work-items/RE-001-i3919-l1map-from-iter-more/verify.py --static
