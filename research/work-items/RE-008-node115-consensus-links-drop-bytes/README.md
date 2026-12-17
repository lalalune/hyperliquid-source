RE-008 node 115 consensus: drop_in_place::<Links> 0x5a3aaf0 matches (relocation-qualified, 240 B)
===================================================================================================

Lane: consensus approach B (issue 3926). One complete .text FDE with LSDA, 0x5a3aaf0..0x5a3abe0, newly
registered in research/byte-windows.json as node115-fp-re008-links-drop-5a3aaf0. No registered window,
inline or in any research/byte-windows/*.json shard, overlapped it before registration (overlaps.py output in
offline.log is empty).

Result
------
| target | extent | bytes | non-relocation bytes equal | raw-equal | relocation bytes |
|---|---|---|---|---|---|
| 0x5a3aaf0 | 0x5a3aaf0..0x5a3abe0 | 240 | 200/200 | 214 | 40 (4 PLT32, 6 GOTPCREL) |

The candidate is codegen-units=2 (rustc 1.95.0, thin LTO, overflow checks, tokio 1.53.1, tikv-jemallocator
0.6.0). Controls with the same source: codegen-units=1 gives 162 bytes, 4, 8 and 16 give 259 bytes; none has
the target length (records.json, offline.log). This shows which partition of this source reproduces the
body, not which setting the node used.

Observations (static reads of artifacts/node/115/hl-node only)
-------------------------------------------------------------
* The function takes the value in rdi. Field +0 is the numbered sender's Arc<Chan>: decrement tx_count at
  chan+0x1c8; on the last sender call Tx::close 0x581c180 on chan+0x80, set the closed bit in the
  AtomicWaker state at chan+0x110 and wake the stored waker through its vtable; then decrement the Arc
  strong count and call drop_slow through GOT slot 0x64e71f0 (R_X86_64_RELATIVE 0x5a8bb00, whose block
  free uses size 0x420: 32 slots of a 32-byte value plus 0x20). Field +8 is an Arc released through slot
  0x64e6eb0 (relative 0x5a8c0f0, the counter drop_slow named in batch 18). Then tail-jump to 0x5a3a1e0 with
  rdi = value+0x28. The two landing pads repeat the remaining releases and resume.
* 0x5a3a1e0 is drop Counted<UnboundedSender<Frame>>, matched and registered by
  RE-008-node115-consensus-identity-batch-18; this rebuild's out-of-line callee of that type has the same
  222-byte shape (not re-registered here).
* 17 direct calls from 7 FDEs (rebuild.py --attribution in offline.log): 0x5a7b2c0 references
  consensus/server.rs 142, 405 and 481, 0x5a7d380 consensus/server.rs 167 and 172; 0x5a3abe0, 0x5a5ba50,
  0x5a5cd10, 0x5a79040 and 0x5a7c7d0 have no consensus Location of their own.

Inferences
----------
* The value is batch 18's Links { numbered: Counted<UnboundedSender<Numbered<Frame>>>, fixed: [u64; 3],
  plain: Counted<UnboundedSender<Frame>> }: Numbered<Frame> is 32 bytes (the 0x420 block), the plain field
  starts at +0x28 and its drop is the batch-18 Counted<UnboundedSender<Frame>> glue. Field names are not
  recovered.
* The numbered sender's Counted drop is inlined only when this unit holds no other user of it; the
  plain one stays out of line because other users (eat_c, eat_c2) share it. This is an inference from this
  source; the batch-18 build (which has more users of the numbered sender) was not compared here.
* The Arc drop_slow calls go through the GOT only when the upstream crate (links-up) drops each sender
  and the counter itself (kn, kf, kc), as in RE-008-node115-consensus-sender-arc-drop-bytes.

Source
------
up/src/lib.rs (crate links-up) holds the Links, Counted, Numbered and Frame layouts copied from
RE-008-node115-consensus-identity-batch-18/source/messages.rs (Body and Row are size stand-ins), the channel
constructors and the droppers. src/main.rs is the downstream binary with the allocator and the users.

Unknowns
--------
* The real field names, and what the five caller FDEs without a Location are.

Reproduce from the repository root
----------------------------------
    P=research/work-items/RE-008-node115-consensus-links-drop-bytes
    (cd $P && sha256sum -c MANIFEST.sha256)
    python3 -B $P/rebuild.py --build
    python3 -B $P/rebuild.py
    python3 -B -m unittest tests.test_node115_consensus_links_drop_bytes

--build runs cargo (offline, locked) five times under work/; nothing captured is executed.
