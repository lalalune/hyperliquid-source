# RE-001 (issue 3919): BOLE three-attempt reserve change at 0x5491190, PARTIAL

Linux x86-64 node 115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. ELF VAs, exclusive ends.
Target: [0x5491190,0x5492434), 4,772 B, owner l1-shared (own Location l1/src/bole/user_state.rs:239:44,
RE-001-node115-function-owners). This packet **localizes** the function and gives a compilable probe.
It matches nothing: no window is registered and no gate changes.

## Result

| Target | Bytes | Probe bytes | Equal normalized instructions | Mnemonic ratio |
| --- | ---: | ---: | --- | ---: |
| 0x5491190 | 4772 | 4419 | 181 of 874 | 0.660 |

| Target | Shape equal in order | Shape ratio | Shape equal as multiset |
| --- | ---: | ---: | ---: |
| 0x5491190 | 439 of 874 | 0.520 | 735 of 874 |

The previous probe of this packet (commit 08f7fb193c) gave 4836 B, 203 of 874, 0.535 and shape 360 / 0.402 / 722
(offline.log, Controls). This version **narrows** the gap in block content (shape, mnemonics) while its stack
offsets differ more, so the normalized-instruction count went down.

Numbers are from [offline.log](offline.log) (compare.py with a fresh build). Normalized means branch and call
targets and rip-relative displacements blanked; nothing else is masked. Shape additionally blanks registers and
rsp offsets (compare.py shape()), so it measures instruction content apart from register and stack allocation.

## Observations (from the node bytes)

- Two direct callers, 0x55a0025 and 0x55a0245. The function does not return its result pointer in RAX, so it
  is an internal function whose return value LLVM dropped.
- Arguments: RDI result (0x118 bytes), RSI a state object passed only to GOT 0x369a210, RDX a request read at
  +0x00/+0x08 (tag and value of an optional amount), +0x10/+0x18 an operation (tag qword, payload word), +0x20 a clearinghouse pointer
  (its +0x10 goes to 0x548f430), +0x28 the reserves (an L1Map of 176-byte pools, a u64 at +0x20), +0x30 token,
  +0x38 optional user-state pointer, +0x40 12 bytes (time), +0x4c 20 bytes (address).
- If +0x38 is null the user state comes from 0x369a210(state, copy of the address).
- Attempt descriptors [None, Some(0.99), Some(0.9)] as an array IntoIter (alive 0..3); the saved result starts
  with tag 4. Same policy as RE-001-node115-bole-three-attempt-selection (0x2bb52a0).
- Per attempt: amount = request amount, or 0x548f430(user, token, op tag, op payload, &{0u64, 0u16}, &ch.+0x10,
  reserves) when absent (its error ends the attempt as tag 3). A factor must lie in [0, 1.01] (error 2); the
  product is zero if not finite, clamped to [0, 2^64] and cast with saturation.
- Pool lookup (tree: search_tree 0x35bf460, values 0xb0 apart; ring: binary_search_by 0x4556410, entries 0xb8)
  gives error 9 when missing; before = pool[+0x18] + pool[+0x20] with the Wei add of l1/src/qtys/impl_wei.rs:6.
  Amount zero gives tag 2.
- A second lookup of the same pool feeds GOT 0x36a0040 with Location l1/src/bole/user_state.rs:239:44.
- The user state (an L1Map with 40-byte entries plus 24 copied bytes) is cloned (BTreeMap clone_subtree
  0x522eeb0 or VecDeque clone 0x5853850, unwrap Location map.rs:306:46), then entry 0x4dc8a10 and
  or_default 0x4da7270 give a 32-byte value of two 16-byte legs, chosen by tag & 1.
- The pool is copied field by field (u64 at +0xa0, u32 at +0xa8) and passed to the matched reserve update
  0x5a0b6e0 with borrow = !(tag & 1), reduce = tag >= 2, &amount and &leg.shares.
- Reduce: old shares 0 gives 16, new > old gives 1, leg.amount = leg.amount * new / old (u128, error 3 above
  u64). Otherwise leg.amount += amount with the add of l1/src/qtys/mod.rs:835.
- GOT 0x36945b0(new user, user, previous equity, token, borrow, reduce, &new pool) must return 0x11.
- Result payload: new pool (0xb0), user clone (0x38), token, address; GOT 0x36a0200(&payload.pool, &time,
  reserves.+0x20); after = cash + lent again; |after - before| must equal the amount (16); when after >= before
  and the tag is 1 or 2 the payload must not be below the amount (5). The delta is branchy: after - before,
  with a jb to a second path that computes before - after and skips the tag test (no cmov, so not abs_diff). Record = (payload, amount, after >= before).
- Retry while the amount was absent and the latest tag is 3 or 4. Final tag 4 gives error 5, tag 3 the error;
  a record with after >= before must pass GOT 0x3bf4fa0(ch, copy of address, token) or the result is error 5.

## Inferences

- The function is the generic BOLE action simulation of l1/src/bole/user_state.rs; 0x548ebd0 (2,132 B, the
  capped update 0x5a0b300) and the seven other callers listed in RE-001-node115-l1-bole-delta share its tail.
- The operation is an enum with payload, as in the 0x2c62820 harness (RE-004-i3908-bole-quote-2c62820):
  Op { Borrow, Supply(u64), Repay(u64), Withdraw }. Rust widens its tag to the u64 alignment, which fits the
  qword load and dword compare in the node; the payload is used only in the Supply/Repay check. Names are ours.

## Probe and build devices

[probe](probe/) is a rustc 1.95.0 cdylib (opt-level 3, overflow checks, ThinLTO, codegen-units 16, jemalloc
symbols). GOT callees are extern "Rust" declarations. Build devices, not claims about the node:
search_tree is an inline(never) stand-in with the node call ABI (std's search_tree was inlined in every setting
tried during the worker run: codegen-units 1/4/16/64/256, lto false/thin/fat, extra BTreeMap get, insert,
remove and collect users; those runs are not recorded in offline.log); max_amount is a black_box stub for
0x548f430; company_* and d* functions add users of shared generics. compare.py builds with
RUSTFLAGS=-Cllvm-args=-import-instr-limit=60 (40 to 60 give the same body): with the default limit the btree
IntoIter::dying_next of the user map is inlined at every drop site, while the node calls it (0x51e06d0, five
call/cmp/jne loops); at 60 the probe calls it at four sites. The search_tree result carries a NonNull node so
that, as in the node, no null test follows the call.

## Unknowns and what still differs

- Block layout and stack slots: the node merges every attempt outcome into one store block (0xff-byte copy
  into the saved result) and drops the previous saved result inside the error branches. The probe now keeps the
  drops but its merge block copies twice (0xff each) and keeps the tag in a register; the node copies the
  success value 0xc9 -> 0x829 before the merge and 0x829 -> 0x389 in it. The node places the ring arm of the
  second pool lookup after the loop latch; the probe places it next to the tree arm.
- Frame: node 0x928 bytes, probe 0x6d8: the node keeps more temporaries alive.
- The float clamp now has the node shape: (0.0..=MAX).contains(&x) picks x, otherwise x.clamp(0.0, MAX).
- Exact source types, field order, the meaning of 0x548f430's settings argument, and unwind data.

## Reproduction

    python3 -B research/work-items/RE-001-i3919-bole-three-attempt-5491190-partial/compare.py BUILD_DIR --diff --disasm

Builds the probe offline (--locked) and prints the comparison; --disasm adds the full target listing that the
observations above are read from. Without BUILD_DIR it prints only the node facts.
This packet closes no gate.
