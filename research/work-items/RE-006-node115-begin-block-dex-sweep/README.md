# RE-006 (issue 3915): begin-block dex sweep 0x2becfd0 (matches)

- Target Linux x86-64 node 115, artifacts/node/115/hl-node, SHA-256
  a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Addresses are ELF virtual addresses.
- Result: one window, 0x2becfd0..0x2bed266 (662 bytes), compiled from harness/ with rustc 1.95.0, opt-level 3,
  overflow checks, ThinLTO, 16 codegen units. The compiled body has the target extent and no byte differs outside
  relocation fields (606 bytes raw-equal; the rest are call, GOT and RIP-relative fields, each checked against
  what it reaches in node 115). The unwind record (CFA program, personality, LSDA call-site and action tables, type
  table) is equal. offline.log holds the commands and their output.
- Method: the relocation fields of the stored body come from the compiled object; verify.py resolves each one in
  node 115 and checks the destination (GOT slot, function start and callee length, .rodata constant), so the
  callees are pinned by address, not reproduced. The six direct callees are stand-ins (not compared here).
- Commands: `python3 verify.py` checks the committed records against the target; `--rebuild` rebuilds the harness
  in a temporary directory and requires the identical body; `--self-test` runs seven negative controls.

## Owner

- Inference: component exchange. The function has two callers, 0x2948700 (action-dispatch lead) and the 46 KB
  block handler 0x2bdf8f0 (exchange lead), and RE-001 owners.tsv.gz gives it no owner of its own. It reads the
  same state layout as the exchange pdi handlers (perp dex Vec at +0x7c0, 0x510-byte entries, flags near +0x42ac)
  and hands its event Vec to 0x241a3c0, an exchange function by the owner table.

## Observations (binary)

- Arguments: rdi state, esi a flag (forwarded as r8b to 0x2d1d600; the u64 parameter of the transfer call is a
  separate constant 1).
- If byte state+0x42ac is set the function returns at once.
- If qword state+0x4050 is not zero and the dex Vec (ptr +0x7c8, len +0x7d0) is not empty: it allocates
  len * 16 bytes and, for each 0x510-byte dex, calls a GOT function (another crate) with the dex and a stack copy
  of the 20-byte address 0xfe..0xfe, subtracts 1,000,000,000 with saturation and stores (qword dex+0x50, amount).
  Then for each pair it calls 0x2a82ea0(result, state, id, &address 0xfe.., 1, amount); a result whose u16 tag is
  not 0x1a2 is moved to a temporary and dropped by 0x2c94f00. The buffer is freed with sdallocx(ptr, len * 16, 0).
- Then an empty Vec (cap 0, ptr 8, len 0) is passed by reference to 0x2d1d600(state+0x3fc8, state+0x3ad8, state,
  &vec, flag) and 0x2d21c80(state+0x4038, byte state+0xb9a, state+0x3ad8, state, &vec), and moved into
  0x241a3c0(vec, state).
- Landing pads: the collect loop and the transfer loop share one pad that frees the buffer; the two update calls
  have a pad that drops the Vec through 0x2c8a810, and that drop has its own terminate (panic_in_cleanup) entry.

## Inferences (codegen-constrained, not proven source text)

- The event element has drop glue that may unwind (a BTreeMap field in the stand-in): with a String-only element
  the Vec drop is inlined and the terminate entry is missing.
- The transfer result is bound by let before the error test: with the call in the if-let scrutinee the address
  temporary lives across the error copy and the frame is 0x20 bytes larger.
- The fourth transfer argument is a 64-bit value: as bool, u8, u32 or a small enum the register assignment of the
  collect loop differs and the body is 661 bytes (offline.log).
- The error type has drop glue large enough to stay out of line (0x2c94f00 is 842 bytes in node 115).
- Names, the state layout outside the read offsets, the error enum and every callee body are inventions of the
  harness.
