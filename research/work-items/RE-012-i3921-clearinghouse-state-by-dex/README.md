RE-012 / 3921: clearinghouseState reader by DEX name (0x297bb50)
==================================================================

- Component: info-api. Target: Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
- Claim: the complete FDE 0x297bb50..0x297bcaf (351 B) matches a rebuilt function outside its relocation
  fields (relocation-qualified, not raw-equal): 328 raw-equal bytes, 24 relocation bytes, 0 other
  differences. Its unwind record (range, CFA program, LSDA) is equal. Newly registered in
  research/byte-windows/fp-info-api.json. No gate change.
- Every number here comes from verify.py; offline.log is the recorded run (generate, rebuild in an empty
  directory, 8 negative controls, the unwind comparison and one negative source variant).

Observed
--------

- Callers: 0x2a46fa1 and 0x2a47368 in 0x2a46df0, the clearinghouseState entry of
  RE-012-info-result-unwind-115 (verify.py checks the two call sites).
- Body: the request is passed by reference (name String at +0, 20-byte user at +0x18). A name of 101 bytes
  or more frees the name, stores the length at output +0x28, tag 0x158 at +0x10 and discriminant 1 at +0.
  Otherwise the user is copied to the stack and the DEX is looked up through GOT slot 0x64e6a68 with
  state +0x1330 and the name. Lookup tag 0x1a2 calls 0x2b91f90 directly with output +8, the user, the
  row, a two-word scope {u32 0, state} and a zero flag; other tags are copied to output +0x10 with
  discriminant 1. The name is freed through _rjem_sdallocx (GOT 0x64df4a0) on every path and in the
  landing pad, which also covers the 0x2b91f90 call.
- 0x2b91f90 builds the 112-byte clearinghouseState reply (RE-012-i3929-clearinghouse-state-reply).

Model and inferences
--------------------

- harness/state.rs: Query {dex: String, user: [u8; 20]}, Result<Reply, Error> of 128 bytes with an
  explicit discriminant, the name guard of RE-012-info-open-query-115 (TooLong carries the length), the
  lookup as an external Rust function, and a stand-in reply builder whose output is not captured.
- The decisive source shape: the lookup and the reply call sit in a helper (by_dex) that returns
  Result<Reply, Error> and is inlined only after optimisation. Inside the helper the reply call cannot
  meet a cleanup, so LLVM writes the reply straight into the result; after inlining the call becomes an
  invoke covered by the name's landing pad. Writing the same two lines inline gives 429 B (offline.log),
  because an invoke result is copied through a stack temporary.
- Reply, State, Dex, Error and Scope layouts are stand-ins sized from the target. The real type names,
  the reply fields, the error variants and the source boundaries are not known. The reply builder body
  is not compared and is not claimed.
- Build model: rustc 1.95.0, -O, overflow checks, rlib with 8 codegen units, then a ThinLTO staticlib with
  5 codegen units and tikv-jemallocator as the global allocator (as RE-012-info-open-query-115/build.sh).
- Placement: relocation fields are compared by binding every symbol to one node address (call
  destination or GOT slot); the reply builder's address 0x2b91f90 is read from the target call.

Reproduce
---------

From the repository root on Linux x86-64 with rustc/cargo 1.95.0 and the locked offline Cargo cache:

    python3 -B research/work-items/RE-012-i3921-clearinghouse-state-by-dex/verify.py --rebuild --self-test

rebuild_match.py is the copy from RE-006-i3921-referrer-cum-stats-rmp; verify.py replaces its cargo build
with the two rustc invocations above.
