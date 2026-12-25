# Node 115: indexed item step over a state (three instances)

Three functions of node 115 (768 bytes each) are rebuilt from the source in
harness/ with rustc 1.95.0 (ThinLTO, overflow checks, 32 codegen units,
jemalloc global allocator). Each body has the extent of its .eh_frame FDE
in the node and no differing byte outside relocation fields; in total 2,239
of the 2,304 bytes are equal as they stand (verify.py, offline.log).

| Address | Size | Caller | Differs from 0x2c32660 in |
| --- | ---: | --- | --- |
| 0x2c32660 | 768 | 0x285d2e0 | - |
| 0x5575080 | 768 | 0x5344330 | call targets only (apply 0x537d0a0, error drop 0x5630000) |
| 0x5575380 | 768 | 0x5344490 | call targets and two state offsets (+0xb9a -> +0x170a, +0x38e0 -> +0x4450) |

Owner: component:action-dispatch in
research/work-items/RE-001-node115-function-owners/owners.tsv.gz (rule
callers-first-party). The part list that allocated these to orderbook by
address carried the label "spot_cancel"; the bytes do not show that it
cancels anything, so the windows are registered under action-dispatch with
a neutral label.

## What the body shows

- Observed: fn(out: &mut Result<(), E>, state, user: &[u8; 20], c: u32,
  idx: usize, max: Option<u64>) where E is the node 0x70-byte, 16-aligned
  error enum (u16 tag, Ok niche 0x1a2). max arrives as tag in r9 and value
  on the stack.
- Observed: if the dword at state+0 is 1, a 32-byte value is made by
  0x421dc00(byte state+0xb9a, state+0x28, state+0x8, 0); otherwise it is 32
  zero bytes.
- Observed: the Option<Vec<0x50-byte item>> at state+0x38e0 (None = cap
  i64::MIN) gives error 0x197 when None; item idx out of range gives 0x198.
  Both errors are built eagerly (ok_or) and dropped on success.
- Observed: then, through GOT slots, amount = 0x3be5790(item, state+0x60)?;
  max set and amount > max gives 0x18e {amount, item+0x30, 0}; the 20-byte
  user is copied to an aligned slot and passed by value to 0x3bf4fa0
  (state+0x80, user, item+0x30, amount); false gives 0x18f with the same
  payload. Otherwise the apply call (0x28b5120 / 0x537d0a0 / 0x537d340)
  gets (item, user, c, &{amount, item+0x30, 0}, &value, state); its error
  is returned, its Ok becomes tag 0x1a2.
- Inferred from builds (search.py, offline.log): the two GOT calls and the
  checks between them come from one function that returns Result<{amount,
  token, kind}, E> and lives in another crate, inlined only by ThinLTO.
  Marked #[inline] (so rustc can inline it at MIR level) it gives 87
  differing bytes in the merged error exit. The user copy needs a wrapper
  with alignment above 1 and below 8, 4 here (none: 740 bytes; 8: 10 differing bytes from the stack
  slot order). max is Option<u64> (a bool and a u64 give mov r13d, r9d
  instead of mov r13, r9: 1 byte).

## What is not established

- All names, the item and state layouts beyond the offsets above, the
  error variant payloads other than the 0x18e/0x18f shape, and the meaning
  of c and of the 32-byte value are stand-ins. Alignment 2 for the user
  wrapper gave the same bytes in a development build that is not part of
  search.py; which alignment the original type has is unknown.
- 0x5575080 is a separate compiled instance (module step_b) of the same
  source with its own apply stand-in; it is not a copy of the 0x2c32660
  body. None of the seven callees is reproduced here (verify.py lists them).
- Object-file comparison with masked relocation fields, no linked image,
  nothing executed. No progress gate changes.

## Reproduce

    python3 verify.py --self-test             (committed bodies and 7 controls)
    python3 verify.py --rebuild --self-test   (also rebuilds the harness)
    python3 search.py                         (rebuilds the negative variants)

offline.log is the raw output of the second and third commands.
