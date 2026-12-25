# RE-010 #3919 · Begin-block BTreeMap destruction

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [previous wave](../RE-010-i3919-exchange-begin-block-drops-wave2/)
left the large-map arm at 167 bytes. This probe reproduces all 176 bytes
of the FDE at `0x247a840..0x247a8f0` outside three bound PLT32 fields.
This is one rust-core dependency (core::ptr::drop_in_place glue for an alloc BTreeMap; retagged from rust-alloc in RE-002-node115-core-owner-corrections-10). No first-party or identity credit.

## Target observations

Begin-block calls `0x2c8c860` at `0x2beaab9`. Its map arm advances the
pointer by eight and jumps at `0x2c8c879` to `0x247a840`. That function
initializes two iteration edges and a count, then reads each value at
node + 0x60 + index × 104. Its three E8 instructions resolve as follows.

| Instruction | RELA offset | Destination | Identification |
| --- | ---: | --- | --- |
| 0x247a8a1 | 98 | 0x244ea80 | BTreeMap IntoIter::dying_next |
| 0x247a8ce | 143 | 0x243a410 | 104-byte value destructor |
| 0x247a8d9 | 154 | 0x244ea80 | Same iterator symbol and FDE |

[bindings.json](bindings.json) retains target bytes, all 12 differing
bytes by offset and exact source symbols. [rebuilt.hex](rebuilt.hex)
retains the unlinked STT_FUNC with zero operands. Both source builds
match the same 164 instruction bytes. Each original RELA has width four
and addend -4. The verifier rejects byte changes, swapped valid
destinations, swapped symbols and shifted callers.

## Interpretation and limits

The MIT probe borrows the earlier wave's allocator and value layout.
An explicit non-unwinding release boundary lets rustc inline the
key/value address calculation while keeping value destruction out of
line. A boxed Any conversion retains the map's monomorphic drop glue.
The wrapper and ABI are probe choices. The original source types,
ABI and unwinding behavior are unknown.

The probe's value destructor matches 169/169 unmasked bytes of the
already registered 189-byte helper, including five references bound to
the sized-free GOT slot. The local iterator helper has different block
layout. To identify its destination, the verifier checks the exact FDE,
the Rust generic symbol and the unlinked [sysroot census](../RE-002-node115-wave20-sysroot-mono-census/)
comparison at that address. Neither helper receives new credit.
The enclosing begin-block body remains open.

## Offline reproduction

Run `python3 -B research/work-items/RE-010-i3919-exchange-begin-block-map104/verify.py`.
It runs two fresh Rust 1.95.0 release builds with Cargo offline and
locked, ThinLTO, 16 codegen units and overflow checks. Unresolved
allocator symbols are allowed for object extraction. No library or
captured program runs. See [offline.log](offline.log).
