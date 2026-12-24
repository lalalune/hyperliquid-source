RE-001 alloc: Vec<(Oid, UntriggeredOrder<M>)>::from_iter and dedup_by of the BookUserState conversion (0x5b7ece0, 0x5b931c0, 0x2319400)
=========================================================================================================================

- Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
- Claim: two complete .eh_frame FDEs, 0x5b7ece0..0x5b7f34b and 0x5b931c0..0x5b9382b (1,643 B each), match a rustc 1.95.0
  rebuild in every byte outside their 36 relocation fields (raw-equal 1,520 and 1,519 bytes; see offline.log). Both windows
  are newly registered (main had no window on either extent).
- Claim: the complete FDE 0x2319400..0x231988c (1,164 B), Vec<(Oid, UntriggeredOrder<M>)>::dedup_by as called by L1Map
  from_iter, matches the same harness built with 3 codegen units in every byte outside its 5 relocation fields (raw-equal
  1,144). Newly registered. Component orderbook, dependency rust-alloc: the code is the
  alloc Vec SpecFromIter body instantiated for the book types.
- Static ELF reads and an offline build only; the node was not executed.

Observations
------------

- Each target has one node caller: 0x4d55220 calls 0x5b7ece0 at 0x4d5525e, 0x4d54d50 calls 0x5b931c0 at 0x4d54d8e
  (verify.py checks the rel32 call). Those two are the L1Map from_iter functions called by the registered From impl
  UserStateSerde -> BookUserState (0x58c2440, 0x58c25f0; RE-010-i3924-book-user-state-from).
- The source iterator is the 72-byte L1Map IntoIter (tag 2 = ring of 0xd0-byte rows, otherwise a BTreeMap IntoIter whose
  values sit at node+0x60 with stride 0xc8). The next row is None when the qword at row+8 is 2, the niche of the order's
  leading Option<u64>. Output rows are 0xe0 bytes: Oid, tag 2 (UntriggeredOrder::Trigger), then the 200-byte TriggerOrder.
- The initial capacity is max(4, lower size_hint + 1), so the L1Map IntoIter forwards size_hint.
- The two compiled bodies are identical. Each relocation symbol reaches one node address. The iterator drop is
  0x5b1c180 in 0x5b7ece0 and 0x5b1c290 in 0x5b931c0 (both registered as xcopy windows). The other destinations are shared.

Rebuild
-------

harness/ is the RE-010-i3924-book-user-state-from harness (MIT cdylib us, with the L1Map stand-in in harness/l1) with
two changes:

1. l1::IntoIter implements size_hint by forwarding to the ring or tree iterator.
2. TriggerOrder and TrailingStopOrder use the field types of the book model in RE-008-node115-vendored-p02-decoders
   (OrderCore { timestamp: Option<u64>, sz, reduce_only, relationships, description, cloid, builder, side, limit_px },
   Trigger { is_market, trigger_px, tpsl }) as plain structs without serde, instead of [u64; N] stand-in blocks.

Build: cargo +1.95.0 rustc --release --offline --locked --lib -- -Csave-temps -Csymbol-mangling-version=v0, thin LTO,
overflow checks, CARGO_INCREMENTAL=0 (verify.py --build).

The dedup 0x2319400 is shared by the L1Map from_iter copies 0x2cfcad0 (call at 0x2cfcb36) and 0x2cfd920 (call at 0x2cfd986),
which serve the other two From copies 0x2399cf0 and 0x2399bb0. It comes from the build with
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=3 (verify.py builds both profiles). Its 5 relocation fields are GOT slots (0x64df4a0,
0x64df508). The 16-unit build emits the 1,239-byte form registered at 0x5b2c380. The unit count is a build device. The
node's own unit split for this crate is not established.

Bounded local probes (scratch builds, not logged here, so stated without numbers): the unchanged RE-010 harness and the
harness with only the size_hint change both give a shorter from_iter that copies rows with memcpy. The node moves the first
row field by field. That happens only with the real field types. The full vendored crate (alt_state_decode with an owning
L1Map IntoIterator added) gives a from_iter of the same length whose instructions agree apart from relocation operands.

Commands
--------

- python3 research/work-items/RE-001-node115-alloc-book-trigger-collect/verify.py (replay against the node)
- python3 research/work-items/RE-001-node115-alloc-book-trigger-collect/verify.py --build (fresh rebuild equals rebuilt.hex)
- python3 research/work-items/RE-001-node115-alloc-book-trigger-collect/register.py (writes the shard and evidence digests)
- python3 tools/run_tests.py --only tests/test_alloc_book_trigger_collect_115.py

offline.log holds the output of verify.py --write.

Unknowns
--------

- Which node copy is the perp and which the spot instance is not established; 0x5b7ece0 is paired with PerpMarket by
  address order only, following RE-010. The type names come from the book model. The node fixes only sizes, offsets, the
  niche and the owned buffers.
- Related, not claimed here: 0x23562a0 and 0x236a780 (2,646 B each) are the same collect in the other book conversion
  copies (callers 0x2cfcad0 / 0x2cfd920, under the From-like functions 0x2399cf0 / 0x2399bb0). In those the iterator drop
  is inlined on the normal paths. The 16-unit build gives the 1,643-byte form. The 3-unit build inlines the drop but is not
  equal (it shares cleanup pads that the node keeps separate). They stay open.
- The registered window 0x5b2c380 (labelled as a staking 224-byte row dedup) is called by 0x4d55220. This harness
  compiles the same bytes outside relocations as Vec<(Oid, UntriggeredOrder<PerpMarket>)>::dedup_by, so its component label
  is probably wrong. That window is not changed here.

Registry (lead review, 2026-12-24)
----------------------------------

This packet's shard was never listed in research/byte-windows.json, so none of its windows counted. Meanwhile
RE-002-node115-l1map-wrap-collect (21f74800a4) registered 0x5b7ece0 and 0x5b931c0 in the listed shard
small-deps-p01.json from its own build. register.py now leaves those two extents out (CREDITED_ELSEWHERE) and
lists the shard, so the one new credit is 0x2319400..0x231988c (dedup_by, 1,164 B). The match evidence for the
two from_iter copies above is unchanged and agrees with RE-002.
