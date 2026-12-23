# RE-010 exchange token bootstrap (2 x 899 B)

Component exchange (issue 3919). Linux x86-64 node 115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Result: two complete FDEs (2 x 899 B = 1,798 B), newly registered, are reproduced
relocation-qualified by one generic function compiled with rustc 1.95.0 (cargo release,
opt-level 3, overflow checks, 1 CGU, ThinLTO, tikv-jemallocator 0.6.0 as global allocator):

| FDE | Bytes | Instance | Raw-equal / reloc bytes | Non-relocation bytes equal |
| --- | ---: | --- | --- | --- |
| 0x55d6390..0x55d6713 | 899 | state flag at +0x170a, callees 0x55c7640, 0x55c9dd0, 0x55c2db0 | 839 / 72 | 827 / 827 |
| 0x55d6720..0x55d6aa3 | 899 | state flag at +0xb9a, callees 0x55c78a0, 0x55c8fe0, 0x55c2510 | 839 / 72 | 827 / 827 |

All non-relocation bytes are equal in both windows (rebuild.py, offline.log). The 18 relocation
fields per window are masked, not linked: their values are not compared with the target.

## Observations (target disassembly)

- Two arguments: sret and the state. Both FDEs are called back to back from 0x55d7661 / 0x55d7671
  (inside the unregistered 0x55d7010, owner lead component:assets). Owner table lead for both FDEs:
  component:exchange (inventory).
- The u64 at state +0xb8 is copied to the stack and formatted with Display through the GOT
  (alloc::fmt::format), giving the name of a 32-byte argument (String, then the two bytes 0x00 0x05).
- The dex_registry forwarder 0x55c7640 (0x55c78a0 in the second copy; registered by
  RE-007-node115-dex-registry-request-forward) is called with a stack array of 20 zero bytes, that argument,
  r8 = 100000, r9 = 0, an uninitialised stack word and a pointer to a 24-byte optional whose byte +0x10 is 2 (None).
- Result tag 0x1a2 is Ok (u64 payload at +8). An error is copied to the sret and returned.
- The index is inserted into the BTreeSet<u64> at state +0x290 (direct call 0x51d4a80, BTreeMap<u64,()>::insert).
- A 20-byte heap string is filled from a 16-byte-aligned constant plus the dword 0x35313631: 18446744073709551615.
  It is cloned into a second 20-byte allocation.
- A 0x30-byte record on the stack holds a 20-byte address (byte 0x32, eleven zero bytes, the index big-endian)
  at +0 and the cloned String at +0x18. It is passed by reference, with a fresh 20-byte zero array, the index,
  r9 = 1 and stack words 8, 0, 0, to the direct callee 0x55c9dd0 (0x55c8fe0). The clone is freed after the call,
  also on error and on unwind.
- The direct callee 0x55c2db0 (0x55c2510) gets the byte at +0x170a (+0xb9a), the index, the first string as
  &str (ptr, 20) and the stack dword 1. The first string is freed at the end, also on error and on unwind.
- Success returns Ok(index) with tag 0x1a2.
- The two bodies differ only in the flag offset (+0x170a, +0xb9a) and in branch and RIP-relative displacements.

## Inferences (rebuild devices; names and types are not proven)

- All names are invented. The function looks like a bootstrap that registers a token named after a counter,
  with supply u64::MAX. What the three callees do is not established here.
- r9 = 0 plus the uninitialised stack word passed to the forwarder are one Option<u64> None (a scalar pair).
- The name is formatted inside the forwarder's argument list. The call's result slot is then live during the
  format call, which gives the target's stack layout (cfg neg_format_stmt formats in a statement before; 890 B).
- The supply string is u64::MAX.to_string(): its digits become a constant that LLVM aligns to 16 (movaps).
  A str literal gave an unaligned load (movups) in an earlier probe build.
- The big-endian index is taken before the supply string is built (cfg neg_late_be: same length, instructions
  scheduled differently), and the record is initialised with the cloned name before the address
  (cfg neg_addr_first: the address stores come in another order).
- The two zero addresses are values that MIR cannot see as constants. Otherwise MIR GVN copies the first zero
  array into the second. In the probe both come from support-crate constructors that LLVM inlines later.
- The record is repr(C) with the address first. rustc would otherwise put the String first.
- The error enum has a u128 variant (alignment 16) and its Ok niche is 0x1a2.
- BTreeMap<u64,()>::insert stays out of line only with some codegen-unit splits: 1, 5 and 7 units give the
  899 B body, 2, 3, 4, 6, 8 and 16 inline the insert (offline.log, sizes only). The packet builds with 1 unit.
  This is a property of the probe crate, not a claim about the node's partitioning.
- The forwarder, reg_token and genesis_tok in the probe are stand-ins. The probe's forwarder is the RE-007
  source with the request's two u64 fields replaced by Option<u64>; it is not compared in this packet.

## Unknowns

- The real names and types, the meaning of the state fields at +0xb8, +0x290, +0x170a / +0xb9a, the 0x32 address
  prefix, the bytes 0x00 0x05 and the values 8 and 1 passed to the callees.

## Negative source shapes (rebuild.py --source-negatives, offline.log)

| Shape (--cfg) | Result |
| --- | --- |
| neg_format_stmt: name formatted in a statement before the call | DIFF |
| neg_late_be: big-endian index taken after the supply string | DIFF |
| neg_addr_first: address initialised before the cloned name | DIFF |

rebuild.py --self-test also rejects 6 corrupted variants of the committed records: binary digest, FDE bound,
overlap, two non-relocation bit flips and a shifted relocation offset.

No gate changes. The exchange identity gate stays false.

## Reproduce

Needs rustc 1.95.0 and the cached tikv-jemallocator 0.6.0 crates. No captured code is run.

    python3 rebuild.py --verify-only --self-test          # committed bodies vs target, no compiler
    python3 rebuild.py --self-test --source-negatives     # live cargo build
