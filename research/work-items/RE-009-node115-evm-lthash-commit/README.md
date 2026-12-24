# RE-009 · EVM state commit into the LtHash tables (0x38c3240), partial model

Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static analysis only; the node is never executed. Issue #3910 (storage part p01).
Target extent 0x38c3240..0x38c3a91 (2129 B, one FDE). No window is registered by this packet.

## Result: partial, not a match

harness/src/main.rs is a Rust model of the function built with rustc 1.95.0, revm-context 41.0.0
(revm-state 41.0.0, alloy-primitives 1.6.1), tikv-jemallocator 0.6.0, thin LTO, codegen-units 16,
plus a one-function path crate harness/stub (hlstub) that stands in for the crate owning the
account writer 0x38c2a40. The rebuild is 2136 B against 2129 B, with 427 against 428 instructions
and 187 normalized diff lines (offline.log). The prologue, iterator setup, call sequence, the
GOT call to the account writer and the emptiness test line up; the remaining gaps are listed
below. The bytes are not equal, so nothing here counts as matched.

## What the code is

Observed in #115 (offline.log has the size numbers; the listing is objdump -d of the extent):

* The argument in RSI is an owned hash table of 0xa8-byte buckets, consumed by a hashbrown
  RawIntoIter (drop helper 0x3ec4180 on unwind). A bucket is (Address, Account) of revm-state 41:
  Address at +0, Account at +0x18 (0x90 bytes: storage table at +0, info at +0x28, info.code Arc at
  +0x70, original_info box at +0x80, status byte at +0x8c).
* Status bit 0x4 (Touched) clear: the account is dropped and skipped. Bit 0x2 (SelfDestructed) set:
  forces a LazyLock at 0x64f01c0 (initializer 0x1568de0, registered as the base build_mode
  argument summary), calls 0x3c27ba0 (registered: LtHash remove_account) with the address and
  0x3c27d10 (registered: LtHash remove_batch) with the table at self+0x1210 and a 20-byte copy of
  the address.
* Otherwise it calls 0x38c2a40(out, self, &address, info) through the GOT slot 0x64e9530 (the
  other callees are direct calls, so the writer lives in a different crate) with the AccountInfo passed in place
  (pointer into the bucket copy, no temporary). The 0x48-byte result is {U256 @0, B256 @0x20,
  u64 @0x40}; if the u64 is 0, the U256 is 0 and the B256 equals KECCAK_EMPTY (constants at 0x452020 /
  0x4537f0), the storage is dropped unread.
* Else every storage slot (0x68-byte (U256, EvmStorageSlot) items, is_cold == 2 is the None niche)
  with original != present goes to 0x3c27a20 (registered: remove_slot) when present is zero, else to
  0x3c287d0 (registered: storage update) with a 56-byte key (slot key, address) and a copy of present.

Inferred: this is first-party code that commits a revm EvmState into the state LtHash. Names in
the model (Db, Lt, Record, put_account, BUILD_MODE) are placeholders. The type of the 0x48-byte
result and the body of 0x38c2a40 are not modelled; the stub only has to be readonly on info (see v7).

## Source shapes that changed the bytes (variants/, numbers in offline.log)

| file | change | size | diff lines |
| --- | --- | ---: | ---: |
| variants/v1.rs | plain for (address, account) in state, Record::is_empty | 2377 | 581 |
| variants/v3.rs | for (ref address, account): bucket memmove and niche test after the copy, as in #115 | 2099 | 397 |
| variants/v4.rs | body inline, derived PartialEq against an EMPTY constant | 2093 | 402 |
| variants/v5.rs | destructured result let Record { balance, code_hash, nonce }: #115 setne / mov al,cl test | 2141 | 469 |
| variants/v7.rs | stub put_account no longer writes through info, so LLVM forwards the bucket pointer | 2060 | 424 |
| variants/v9.rs | 20-byte address copy for remove_batch; value copy for update | 2056 | 230 |
| variants/v10.rs | if !empty { for .. } instead of continue (separate storage-free block, frame 0x348) | 2142 | 213 |
| variants/v11.rs | update takes the U256 by value (previous model, same bytes as v10) | 2142 | 213 |
| variants/v12.rs | v11 with the account writer moved to the hlstub crate: GOT call as in #115 | 2142 | 211 |
| variants/v13.rs | v12 with let rec = writer(..) and field tests on rec | 2080 | 294 |
| variants/v14.rs | v12 with match on the result, emptiness as a guard | 2080 | 294 |
| variants/v15.rs | v12 with match on the result, storage loop inside the arm | 2144 | 342 |
| variants/v16.rs | main.rs with let rec = writer(..); is_empty_rec(rec): frame 0x348 and result at rsp+0x258 as in #115, but more register differences | 2144 | 220 |
| harness/src/main.rs | v12 with the emptiness test in a by-value helper (is_empty_rec) whose bindings die before the storage loop | 2136 | 187 |

## Open differences

1. Storage loop: #115 copies the whole 0x68-byte item to the stack and tests is_cold from the copy,
   then copies the 0x48-byte slot; the rebuild reads is_cold from the bucket and copies field-wise.
   (ref key, slot), (key, ref slot) and an iterator filter were worse (worker notes).
2. Frame: #115 has a 0x348 frame with the writer result alone at rsp+0x258, directly under the bucket
   copy; the rebuild has a 0x308 frame and stack colouring puts the result in the slot of the
   storage-loop item. Inferred, not proved: in #115 the result alloca is live across the storage loop (or has no
   lifetime markers). Tried and worse: a named result binding with field tests (v13), a match on
   the result with a guard (v14) or with the loop inside the arm (v15); numbers in the table.
   Also tried in scratch builds, not committed and so given without numbers: a Copy result kept
   in a binding (worse), and a method on the result in the stub crate, by value or by reference
   (same size and diff count as the local helper).
   v16 (binding the result, then moving it into the helper) gives the #115 frame (0x348), the
   result at rsp+0x258 and balance at rsp+0x120, but more diff lines: its storage iterator sits
   below the loop item, the reverse of #115, which follows from open difference 1 (inferred:
   frame objects are ordered by use density, and the whole-item copy adds uses to the item).
3. Register allocation follows from 1 and 2.

## Reproduce

    bash research/work-items/RE-009-node115-evm-lthash-commit/build.sh [path/to/variants/vN.rs]

Needs the 1.95.0 toolchain and crates.io sources for the locked crates; output goes under TMPDIR.
