RE-008 node 115 consensus: VecDeque<T>::iter (0x198-byte T) 0x24cdad0 (byte-identical, 111 B)
=============================================================================================

Lane: consensus approach B (issue 3926). One complete .text FDE, newly registered in
research/byte-windows.json: 0x24cdad0..0x24cdb3f (node115-fp-re008-vecdeque-iter-24cdad0). No
registered window (inline or in any research/byte-windows/*.json shard) overlapped it before
registration (overlaps.py output in offline.log is empty).

Result
------

src/main.rs (rustc 1.95.0 stable, lto=thin, overflow-checks, codegen-units=16, tikv-jemallocator
0.6.0) builds VecDeque<E>::iter for E = [u64; 51] (0x198 bytes) as an out-of-line function. Its
111 bytes equal the target FDE byte for byte; the function has no relocations.

| target | extent | bytes | equal | relocation bytes |
|---|---|---|---|---|
| 0x24cdad0 | 0x24cdad0..0x24cdb3f | 111 | 111/111 | 0 |

Controls (records.json, offline.log):

| build | result |
|---|---|
| codegen-units=1 | 108 B, does not reproduce: the output pointer is not returned in rax (no mov rax, rdi) and registers differ |
| codegen-units=4 | reproduces (111/111) |

The codegen-units=1 control fails, so the codegen-unit count matters for this function. The packet
uses 16 (cargo's release default); 4 gives the same bytes.

Observations (static reads of artifacts/node/115/hl-node only)
-------------------------------------------------------------

* rsi = &VecDeque { cap +0, ptr +8, head +0x10, len +0x18 }. If len is 0, all indices are 0.
  Otherwise head is reduced modulo cap by one conditional subtract; if len fits before the
  wrap point, the first slice is [head, head+len) and the second empty; else the first is
  [head, cap) and the second [0, len - (cap - head)). Each index is scaled by 0x198. The
  result {a.start, a.end, b.start (= ptr), b.end} is stored through rdi and rdi is returned
  in rax.
* One FDE, no LSDA. Four direct callers (rebuild.py --attribution): 0x2e0ec44 in FDE 0x2e098e0
  (references consensus/mempool.rs 358, 909, signature_tracker.rs 58, state.rs 550, 669, 682,
  timer.rs 23), 0x2e150ee in FDE 0x2e13ea0 (no consensus Location references), 0x2e182a3 in FDE
  0x2e157c0 (mempool.rs 516, 517) and 0x2e1f344 in FDE 0x2e1da10 (mempool.rs 809).
* At each call site the four result words are copied into a larger value next to the
  constant 2, which looks like a tag of an enum iterator whose variant 2 holds this iter.

Inferences
----------

* Some consensus mempool state keeps a VecDeque of 0x198-byte entries and iterates it
  through an enum of iterators.

Unknowns
--------

* The element type, the enum's other variants and why the target keeps iter out of line.
  In this rebuild it stays out of line only behind std::hint::cold_path() at every call site.
