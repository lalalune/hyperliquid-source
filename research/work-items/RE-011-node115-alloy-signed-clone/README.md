RE-011 #3923: alloy-consensus Signed<T>::clone, four out-of-line instances
===========================================================================

Target: Linux x86-64 hl-node #115, a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Addresses are ELF VAs. The captured binary was read, never run.

Result
------

Four complete FDEs, 3,072 bytes, are equal outside their relocation fields to rustc 1.95.0 builds of the
upstream alloy-consensus 1.7.3 derived Clone of Signed<T> (fields tx, signature, hash: OnceLock<B256>):

| #115 | bytes | type |
|---|---|---|
| 0x2330450 | 997 | Signed<TxEip7702> |
| 0x2330840 | 751 | Signed<TxEip1559> |
| 0x2330b30 | 703 | Signed<TxEip2930> |
| 0x2330df0 | 621 | Signed<TxLegacy> |

2,844 non-relocation bytes are equal (every one); verify.py decodes every relocation field in #115 and
checks it against what the harness relocation means (callees, GOT slots, panic strings and locations
once_lock.rs:633 and once/futex.rs:91). This is upstream code: the windows carry dependency
vendored-crates and component foundation, the attribution of the neighbouring alloy-consensus window
0x2331060 (TxEip4844::clone). Part lists had them as Root descriptor constructors; that label was wrong.

Observations
------------

* Each instance has exactly two direct callers in #115, at the sites listed in targets.json, in the
  functions 0x22b38a0 (620 B) and 0x22b32a0 (1525 B). 0x22b38a0 dispatches over five variants: 0 Legacy,
  1 Eip2930, 2 Eip1559, 3 Eip4844 (TxEip4844::clone 0x2331060 plus an inlined OnceLock clone), 4 Eip7702.
  That is an EthereumTxEnvelope clone. Those two callers are not part of this packet (rust-alloc lanes).

Build recipe (what changed the bytes)
-------------------------------------

* Two callers per Signed<T>::clone. With one caller LLVM inlines each body (single-call bonus). The
  harness takes the address of <TxEnvelope as Clone>::clone and <EthereumTxEnvelope<TxEip4844> as
  Clone>::clone; that build gives 620+3 and 1525+3 B envelopes, close to the two #115 callers (not claimed).
* Taking the address of Signed<T>::clone itself is wrong: it keeps the sret pointer return in RAX.
* <Vec<AccessListItem> as Clone>::clone (0x23229b0 in #115, 368 B, a third caller at 0x2a00cbf) must
  have its address taken, or argument promotion passes (ptr, len) in place of &Vec.
* bytes 1.11.1 (not 1.12.2): with 1.12.2 the Bytes vtable drop in the TxLegacy cleanup gets a loaded
  value in RDI where #115 passes the address of the data field.
* ThinLTO, opt-level 3, overflow checks, default 16 codegen units, prefixed jemalloc.

Inferences and unknowns
-----------------------

* The Rust type names come from the upstream source shape (callees TxEip1559 / AccessList drops,
  variant order); #115 has no symbols for them.
* The alloy-consensus version is inferred from the neighbouring window label (1.7.3); 2.1.1 has the same
  Signed definition and was not built.

Reproduce
---------

  python3 verify.py           # committed bodies against #115 (no build)
  python3 verify.py --build   # rebuild the harness offline (crates from the local cargo registry) and require the same bodies

offline.log holds the commands and their output.
