# RE-001 (issue 3919): BOLE three-attempt reserve change at 0x5491190, PARTIAL

Linux x86-64 node 115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. ELF VAs, exclusive ends.
Target: [0x5491190,0x5492434), 4,772 B, owner l1-shared (own Location l1/src/bole/user_state.rs:239:44,
RE-001-node115-function-owners). This packet **localizes** the function and gives a compilable probe.
It matches nothing: no window is registered and no gate changes.

## Result

| Target | Bytes | Probe bytes | Equal normalized instructions | Mnemonic ratio |
| --- | ---: | ---: | --- | ---: |
| 0x5491190 | 4772 | 4836 | 203 of 874 | 0.535 |

Numbers are from [offline.log](offline.log) (compare.py with a fresh build). Normalized means branch and call
targets and rip-relative displacements blanked; nothing else is masked.

## Observations (from the node bytes)

- Two direct callers, 0x55a0025 and 0x55a0245. The function does not return its result pointer in RAX, so it
  is an internal function whose return value LLVM dropped.
- Arguments: RDI result (0x118 bytes), RSI a state object passed only to GOT 0x369a210, RDX a request read at
  +0x00/+0x08 (tag and value of an optional amount), +0x10 kind, +0x18 a limit, +0x20 a clearinghouse pointer
  (its +0x10 goes to 0x548f430), +0x28 the reserves (an L1Map of 176-byte pools, a u64 at +0x20), +0x30 token,
  +0x38 optional user-state pointer, +0x40 12 bytes (time), +0x4c 20 bytes (address).
- If +0x38 is null the user state comes from 0x369a210(state, copy of the address).
- Attempt descriptors [None, Some(0.99), Some(0.9)] as an array IntoIter (alive 0..3); the saved result starts
  with tag 4. Same policy as RE-001-node115-bole-three-attempt-selection (0x2bb52a0).
- Per attempt: amount = request amount, or 0x548f430(user, token, kind, limit, &{0u64, 0u16}, &ch.+0x10,
  reserves) when absent (its error ends the attempt as tag 3). A factor must lie in [0, 1.01] (error 2); the
  product is zero if not finite, clamped to [0, 2^64] and cast with saturation.
- Pool lookup (tree: search_tree 0x35bf460, values 0xb0 apart; ring: binary_search_by 0x4556410, entries 0xb8)
  gives error 9 when missing; before = pool[+0x18] + pool[+0x20] with the Wei add of l1/src/qtys/impl_wei.rs:6.
  Amount zero gives tag 2.
- A second lookup of the same pool feeds GOT 0x36a0040 with Location l1/src/bole/user_state.rs:239:44.
- The user state (an L1Map with 40-byte entries plus 24 copied bytes) is cloned (BTreeMap clone_subtree
  0x522eeb0 or VecDeque clone 0x5853850, unwrap Location map.rs:306:46), then entry 0x4dc8a10 and
  or_default 0x4da7270 give a 32-byte value of two 16-byte legs, chosen by kind & 1.
- The pool is copied field by field (u64 at +0xa0, u32 at +0xa8) and passed to the matched reserve update
  0x5a0b6e0 with borrow = !(kind & 1), reduce = kind >= 2, &amount and &leg.shares.
- Reduce: old shares 0 gives 16, new > old gives 1, leg.amount = leg.amount * new / old (u128, error 3 above
  u64). Otherwise leg.amount += amount with the add of l1/src/qtys/mod.rs:835.
- GOT 0x36945b0(new user, user, previous equity, token, borrow, reduce, &new pool) must return 0x11.
- Result payload: new pool (0xb0), user clone (0x38), token, address; GOT 0x36a0200(&payload.pool, &time,
  reserves.+0x20); after = cash + lent again; |after - before| must equal the amount (16); when after >= before
  and kind is 1 or 2 the limit must not be below the amount (5). Record = (payload, amount, after >= before).
- Retry while the amount was absent and the latest tag is 3 or 4. Final tag 4 gives error 5, tag 3 the error;
  a record with after >= before must pass GOT 0x3bf4fa0(ch, copy of address, token) or the result is error 5.

## Inferences

- The function is the generic BOLE action simulation of l1/src/bole/user_state.rs; 0x548ebd0 (2,132 B, the
  capped update 0x5a0b300) and the seven other callers listed in RE-001-node115-l1-bole-delta share its tail.
- kind 0..3 reads as borrow, supply, repay, withdraw. All names in the probe are ours.

## Probe and build devices

[probe](probe/) is a rustc 1.95.0 cdylib (opt-level 3, overflow checks, ThinLTO, codegen-units 16, jemalloc
symbols). GOT callees are extern "Rust" declarations. Build devices, not claims about the node:
search_tree is an inline(never) stand-in with the node call ABI (std's search_tree was inlined in every setting
tried during the worker run: codegen-units 1/4/16/64/256, lto false/thin/fat, extra BTreeMap get, insert,
remove and collect users; those runs are not recorded in offline.log); max_amount is a black_box stub for
0x548f430; company_* and d* functions add users of shared generics.

## Unknowns and what still differs

- Block layout and stack slots: the node merges every attempt outcome into one store block (0xff-byte copy
  into the saved result) and drops the previous saved result inside the error branches; the probe does not.
- The float clamp: the node branches to maxsd/minsd only when the value is out of range; f64::clamp folds.
- Kind is loaded as a qword and compared as a dword in the node (byte in the probe).
- Exact source types, field order, the meaning of 0x548f430's settings argument, and unwind data.

## Reproduction

    python3 -B research/work-items/RE-001-i3919-bole-three-attempt-5491190-partial/compare.py BUILD_DIR --diff --disasm

Builds the probe offline (--locked) and prints the comparison; --disasm adds the full target listing that the
observations above are read from. Without BUILD_DIR it prints only the node facts.
This packet closes no gate.
