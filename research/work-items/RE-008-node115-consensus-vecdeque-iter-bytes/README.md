RE-008 node 115 consensus: VecDeque<T>::iter (0x198-byte T) 0x24cdad0 and struct drop 0x2e066f0 (byte-identical 111 B, relocation-qualified 203 B)
==================================================================================================================================================

Lane: consensus approach B (issue 3926). Two complete .text FDEs, newly registered in
research/byte-windows.json: 0x24cdad0..0x24cdb3f (node115-fp-re008-vecdeque-iter-24cdad0, first commit)
and 0x2e066f0..0x2e067bb (node115-fp-re008-vecdeque-iter-2e066f0, follow-up). No registered window
(inline or in any research/byte-windows/*.json shard) overlapped either before registration
(overlaps.py output in offline.log is empty).

Result
------

src/main.rs (rustc 1.95.0 stable, lto=thin, overflow-checks, codegen-units=16, tikv-jemallocator
0.6.0) builds VecDeque<E>::iter for E = [u64; 51] (0x198 bytes) as an out-of-line function. Its
111 bytes equal the target FDE byte for byte; the function has no relocations.

| target | extent | bytes | equal | relocation bytes |
|---|---|---|---|---|
| 0x24cdad0 | 0x24cdad0..0x24cdb3f | 111 | 111/111 | 0 |
| 0x2e066f0 | 0x2e066f0..0x2e067bb | 203 | 191/191 non-relocation | 12 (1 PLT32 to 0x244be40, 2 GOTPCREL to the jemalloc sized free) |

The same source also builds drop_in_place<Hv> for Hv = { a: Vec<[u8; 32]>, k: u64, b: UnsafeCell<Hs> } with
Hs = { M(BTreeSet<[u8; 32]>), L(Vec<[u8; 32]>, u64) }. L is the larger variant, so Hs is niche-encoded on
L's Vec capacity (M is capacity == i64::MIN); UnsafeCell hides that niche so b stays after k. dropset()
consumes a second set with a for loop, so BTreeSet IntoIter::dying_next has two callers and stays out of
line, as 0x244be40 does in the target, while the set's drop is inlined into Hv's drop.

Controls (records.json, offline.log):

| build | result |
|---|---|
| codegen-units=1 | 108 B, does not reproduce: the output pointer is not returned in rax (no mov rax, rdi) and registers differ |
| codegen-units=4 | reproduces 0x24cdad0 (111/111) |
| codegen-units=1 and 4, 0x2e066f0 | 203 B, do not reproduce: they test capacity == 0 before capacity == i64::MIN (test/je ahead of neg/jno); the target and the codegen-units=16 candidate test i64::MIN first and check 0 on the Vec path (jae) |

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
* 0x2e066f0: free the Vec at +0 (capacity * 32, flags 0); then if the word at +0x20 is i64::MIN, drain the
  BTreeSet at +0x28 (root, height +0x30, length +0x38) by calling 0x244be40 until it returns no handle;
  else free the Vec at +0x20/+0x28 if its capacity is nonzero. Four direct callers in three FDEs
  (rebuild.py --attribution): 0x2e1d56c in FDE 0x2e1b6b0, which references consensus/state.rs (123), and
  0x2dd9aac, 0x2dfa423, 0x2dfa43c in FDEs 0x2dd9aa0 and 0x2dfa400 without consensus Location references.
* At each call site the four result words are copied into a larger value next to the
  constant 2, which looks like a tag of an enum iterator whose variant 2 holds this iter.

Inferences
----------

* Some consensus mempool state keeps a VecDeque of 0x198-byte entries and iterates it
  through an enum of iterators.

Unknowns
--------

* 0x2e066f0: the real element and key types (only their 32-byte size is fixed) and the 8-byte value
  at +0x18 and inside L.

* The element type, the enum's other variants and why the target keeps iter out of line.
  In this rebuild it stays out of line only behind std::hint::cold_path() at every call site.
