RE-010 #3924: tokio broadcast channel instances (Recv::poll 0x59d6520 and four siblings)
=========================================================================================

- Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
- Claim: five complete .eh_frame FDEs equal a rustc 1.95.0 rebuild with tokio 1.53.1 (features sync, parking_lot)
  in every byte outside their relocation fields, 0 non-relocation diffs each, 1,458/1,610 raw-equal (offline.log):

  | node | bytes | raw-equal | function | component / dependency |
  |---|---|---|---|---|
  | 0x59d6520 | 312 | 288 | broadcast Recv<Ev>::poll | node-runtime / vendored-crates |
  | 0x5969290 | 463 | 409 | Drop for broadcast Receiver<Ev> | foundation / vendored-crates |
  | 0x5963aa0 | 462 | 422 | broadcast Sender<Ev>::send | foundation / vendored-crates |
  | 0x594de60 | 225 | 209 | drop glue of Box<[Mutex<Slot<Ev>>]> | node-runtime / rust-core |
  | 0x5956b80 | 148 | 130 | drop glue of the payload Ev | node-runtime / rust-core |

  Components follow the owner table (RE-001-node115-function-owners): 0x59d6520 and 0x594de60 have only
  node-runtime callers, 0x5969290 and 0x5963aa0 are tokio locations (foundation, like the other tokio windows),
  0x5956b80 had no owner of its own; all its callers are the channel functions of this packet.
- Static ELF reads and an offline build only; the node was not executed.

Observations
------------

- 0x59d6520 takes (out, Pin<&mut Recv>, cx): it calls recv_ref 0x59640e0 with receiver, waiter and cx.waker(), maps
  the result through a jump table (Empty to Pending tag 2, Lagged(n) to 1,1,n, Closed to 1,0), clones the slot value
  (Arc increments with the overflow ud2) and inlines the RecvGuard drop: rem decrement at slot+0x20, value drop
  0x5956b80 when it reaches zero, then the parking_lot byte unlock with unlock_slow through the GOT.
- recv_ref 0x59640e0 has two callers: 0x59d6520 and 0x5969290 (the Receiver drop drains to the tail). The payload
  drop 0x5956b80 has six: the slot buffer drop 0x594de60, the send 0x5963aa0 (twice), 0x5969290 and 0x59d6520.
- 0x5956b80 drops either Arc at word 0 plus an optional Arc at word 1, or (word 0 null) one Arc at word 1; the three
  Arc drop_slow calls go through three distinct GOT slots (0x64e4f98, 0x64e4fa0, 0x64e4cb8), so the variants hold
  three distinct Arc payload types.

Rebuild
-------

harness/: bin crate bc (thin LTO, overflow checks, 16 codegen units, tikv-jemallocator 0.6.0, v0 symbols) with tokio,
parking_lot and their dependencies taken from the vendored copies on main (src/net-utils/vendor). Ev is
  enum Ev { One(Arc<ty::C>), Two(Arc<ty::A>, Option<Arc<ty::B>>) }
with the Arc payload types in a second crate ty. The harness functions create a channel, send, drop a sender,
drop a receiver and poll recv() in several callers. Bounded probes (not in the log): with only receiver users the
payload drop is inlined into an out-of-line RecvGuard drop and Recv::poll is 216 B; adding the sender and channel
users gives the node shapes. In the receiver-only probe 2 codegen units also inlined Recv::poll into Coop::poll.

Inference and unknowns
----------------------

- Ev is a layout stand-in. The node payload type (the item a node-runtime task broadcasts) is not identified, and
  recv_ref 0x59640e0 (1,190 B in the node, 1,132 B here) is not matched by this harness.
- The functions are generic tokio code; the credit is a dependency rebuild, not first-party logic.

Commands
--------

- python3 research/work-items/RE-010-i3924-broadcast-recv/verify.py (replay against the node)
- python3 research/work-items/RE-010-i3924-broadcast-recv/verify.py --build (fresh offline rebuild equals rebuilt.hex)
- python3 tools/run_tests.py --only tests/test_action_dispatch_i3924_broadcast_recv_115.py

offline.log holds the output of verify.py --write.
