RE-001 (issue 3913): BOLE single reserve change with caps at 0x548ebd0, PARTIAL
=====================================================================================

Linux x86-64 node 115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. ELF VAs, exclusive ends.
Target: [0x548ebd0,0x548f424), 2,132 B, owner l1-shared (own Location l1/src/bole/user_state.rs:239:44,
RE-001-node115-function-owners). This packet **localizes** the function and gives a compilable probe.
It matches nothing: no window is registered and no gate changes.

Result
------

| Target | Bytes | Probe bytes | Equal normalized instructions | Mnemonic ratio |
| --- | ---: | ---: | --- | ---: |
| 0x548ebd0 | 2132 | 2098 | 136 of 416 | 0.737 |

Numbers are from [offline.log](offline.log) (compare.py with a fresh build and --variants). Normalized means
branch and call targets and rip-relative displacements blanked; nothing else is masked.

Observations (from the node bytes, listed in offline.log with --disasm)
-----------------------------------------------------------------------

- Two direct callers, 0x5490b88 and 0x5492a02. The function does not return its result pointer in RAX.
- Arguments: RDI result (0x110 bytes), RSI a user BOLE state (L1Map of 40-byte entries plus 24 bytes), RDX a
  64-byte request: +0x00 token, +0x08 amount, +0x10 reserves pointer, +0x18 16 bytes of options (limit u64,
  byte +0x20 minimum health class, byte +0x21 utilization cap selector, byte +0x22 read by the reserve update),
  +0x28 20-byte address, +0x3c borrow flag, +0x3d reduce flag.
- On entry the node copies the address (20 B) and the options (16 B) to the stack and loads every request
  field before testing the amount.
- Amount zero gives tag 2 with +0x108 = 0. A missing pool (tree: search_tree 0x35bf460, no null check on
  the found node, values 0xb0 apart; ring: binary_search_by 0x4556410, entries 0xb8) and an error of
  GOT 0x36a0040 (Location l1/src/bole/user_state.rs:239:44) both give error 12 (tag 3, code at +8).
- The user state is cloned (BTreeMap clone_subtree 0x522eeb0 with unwrap Location map.rs:306:46, or VecDeque
  clone 0x5853850), then entry 0x4dc8a10 and or_default 0x4da7270 give a 32-byte value; the leg at offset
  16 * !borrow is used and its shares (+8) are read before the update.
- The pool is copied field by field and passed to the matched capped reserve update 0x5a0b300
  (RE-001-bole-reserve-update-5a0b300) with borrow, reduce, &options (by pointer), &amount and &leg.shares.
  Its error code is passed through. The 176-byte Ok value is moved as tag, byte +8 and two 0xa7-byte memcpy.
- Amount zero after the update gives tag 2. Reduce: old shares 0 or new shares above old give 12, otherwise
  leg.amount = new * amount / old through __udivti3 (12 above u64). Otherwise leg.amount += amount with the
  quantity report of l1/src/qtys/mod.rs:835:1 (GOT 0x4524e40, edi 0) and saturation.
- When borrow != reduce and byte +0x28 of the reserves is set: selector 0 caps GOT 0x369ff10(&pool) at
  0x5666e940f000 (0.95e14), selector 2 at 0x51dac207a000 (0.9e14), other selectors skip; an error gives 12,
  a value above the cap gives 4.
- Health is checked when borrowing (not reduce), or when reducing a supply whose pool first word is non-zero:
  0x5494720(&out, &user, reserves, limit, 0); class 0..3 from three thresholds; class below byte +0x20 gives 1.
- GOT 0x36939f0(&user, token, borrow, &pool, limit) must return 13 (its code is passed through) and
  GOT 0x36945b0(&user, &old user, equity, token, borrow, reduce, &pool) must return 0x11 (else 12).
- Success: result = pool (0xb0), user clone (0x38) at +0xb0, token +0xe8, address +0xf0, amount +0x108.
- Early errors drop the user clone with an inlined L1Map drop (dying_next 0x51e06d0 loop); errors after
  the health check call drop_in_place 0x5636db0 out of line.

Inferences
----------

- This is the single-attempt sibling of 0x5491190 (RE-001-i3919-bole-three-attempt-5491190-partial) and calls
  the capped reserve update instead of the uncapped one. 0x2bb98a0 (2,133 B) is reported as a near twin.
- The result is Result<(Option<Payload>, u64), Error> with an Error of 13 variants (Ok niche 13 in the
  0x36939f0 test); codes 1, 4 and 12 are stored here. Names in the probe are ours.
- The first 24 bytes of the pool are not Option<u64> plus a u64 as in the 0x5491190 probe: a payload typed
  as a pair (probe: Option<(u8, u64)>) reproduces the tag, byte, 0xa7-byte memcpy move of the update
  result; variant 0 in offline.log does not. The real type is unknown.
- Reading the request fields into a tuple at the top gives the closest entry block; destructuring with
  let Req { .. } = req (variant 5) is further away (2010 B, mnemonic ratio 0.622).

Probe and build devices
-----------------------

[probe](probe/) is a rustc 1.95.0 cdylib (opt-level 3, overflow checks, ThinLTO, codegen-units 16, jemalloc
symbols), derived from the 0x5491190 probe. GOT callees are extern "Rust" declarations. Build devices, not
claims about the node: search_tree is an inline(never) stand-in with the node call ABI; health is a
black_box stub for 0x5494720; change (source of the matched 0x5a0b300) has its address taken so LLVM keeps
the options pointer argument; company_* and d* functions add users of shared generics.

Unknowns and what still differs
-------------------------------

- The probe returns the result pointer in RAX; the node does not.
- Register allocation and stack slots (frame 0x3c8 in the node), the late out-of-line drop_in_place call,
  the block placement of the utilization and drop blocks, and the branch polarity of several Result tests.
- Logged negative variants: Option<u64> or Option<[u8; 8]> pool heads, match instead of ?, a Cell in the
  request (no change), the request by value (no change) and destructuring (variant 5). Real field types and unwind data are unknown.

Reproduction
------------

    python3 -B research/work-items/RE-001-l1-shared-bole-capped-change-548ebd0-partial/compare.py BUILD_DIR --variants --diff --disasm

Builds the probe offline (--locked) and prints the comparison; --variants rebuilds the logged variants.
Without BUILD_DIR it prints only the node facts. This packet closes no gate.
