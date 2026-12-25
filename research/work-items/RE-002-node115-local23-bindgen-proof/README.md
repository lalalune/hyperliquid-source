# RE-002 #3929 · Bindgen and the RocksDB iterator consumer

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Assignment base `ba5a3c6178520cae7e6bfb38ef0ab7b28779f0e8`.
The shared checkout advanced during analysis. The vendor inputs, comparison
shard and linked reference were unchanged through
`6670d3d45ec602add82c776f12ab49f3c804f210`.

Which consumer uses the generated key and value out-parameters, and when
can the iterator advance? All addresses below are unrebased ELF VAs.

## Observed in the caller

The zPLR CIE selects signed PC-relative four-byte FDE addresses.
FDE `0x1100bb8` gives `[0x2398df0,0x239903f)`. The entry checks
byte [rsi+0x41]. On the zero path it loads r15 from [rsi+0x38] and
passes that same handle in rdi to all five iterator calls. The log gives
the raw instruction groups, RIP-relative slots and RELA destinations.

* At 0x2398e18 valid returns a flag tested in al. Zero branches to
  0x2398efc, which sets byte +0x41 to one.
* At 0x2398e37 key and 0x2398e56 value each receive rsi = rsp+0x10
  after a fresh eight-byte zero store. The wrappers dereference the
  handle and dispatch through vtable offsets +0x48 and +0x50 respectively.
  Each saves rsi in rbx, stores the full rdx through rbx after dispatch
  and leaves rax intact. This bridges a two-register Slice result to a
  pointer return and one 64-bit output.
* The caller saves the key pointer in r13 and length in rbp before
  reusing the slot. It tests r13 after the value call, branching to
  0x2398efc on zero. Otherwise it spills the value pointer at rsp+0x30
  and the value length at rsp+8. At 0x2398eae the memcpy source in rsi
  comes from r13 and rdx from the key length via rcx. At 0x2398ee3 rsi
  comes from rsp+0x30 and rdx from rsp+8 via rcx. Both zero-length
  branches skip allocation and still reach their copy site.
* Only after both copies does the compare at 0x2398ee9 select prev
  for byte +0x40 equal to one and next otherwise. Both join at 0x2398f71.

## Source comparison and limits

Under `src/node115-db/vendor`, bindgen-0.65.1/codegen/mod.rs maps
size_t to usize when requested. librocksdb-sys-0.11.0+8.1.1/build.rs
requests that option on regeneration. For the default headers on GNU
Linux x86-64 it copies bindings-x86_64-unknown-linux-gnu.rs, whose
generator banner identifies 0.65.1. The C header, db/c.cc and the
generated extern declarations agree on the out-parameter. Assuming
SysV AMD64 and the conventional C++ Slice layout, the observed sequence
fits rocksdb-0.21.0/src/db_iterator.rs item, key_impl, value_impl and
DBIteratorWithThreadMode::next, including ownership before advance.
The null test is an observed branch. Its original Rust expression is unknown.

The existing native windows supplied five wrapper candidates. This packet
adds their caller bindings, two imported copy edges and the shared length
slot interpretation. It independently hashes both sides and compares
all 83 bytes across five wrappers against the prior GCC source link,
with zero differences and no masks. No new build or Rust byte match is
claimed. The caller name and field meanings are inferred. Neither 0.65.1
nor the supplied 0.73.2 lead is established as a target build dependency.
Recovering the generator version requires independent target build records.
Concrete dynamic iterator types and a source rebuild of the 591-byte
caller remain open. No acceptance gate changes.

## Offline replay

Python 3.12.14, pyelftools 0.33, Capstone 5.0.7 x86-64, GNU objdump
2.47.20260726 with -d -Mintel for manual inspection. Run from the
repository root with the node and prior linked-code.bin materialized.

```sh
python3 -B research/work-items/RE-002-node115-local23-bindgen-proof/verify.py >work/recheck
diff -u research/work-items/RE-002-node115-local23-bindgen-proof/offline.log work/recheck
(cd research/work-items/RE-002-node115-local23-bindgen-proof && shasum -a 256 -c MANIFEST.sha256)
```

The in-memory controls exchange two valid RELATIVE destinations and
change only the value output LEA displacement from +0x10 to +0x18.
Both fail their specific checks independently of whole-file hashing.
