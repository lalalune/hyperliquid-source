# RE-012 #3921: Profiled read closure that clones the shared pointer behind its lock

- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Task: RE-012, component `info-api`, issue #3921.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.

**Result.** The complete function `0x2a59e90..0x2a5a488` (1,528 bytes, 1,340 equal without masking) equals a function that rustc 1.95.0 emits for the harness in this packet outside its 47 relocation fields, with an equal unwind program and a byte-identical exception table.

## Observed in the node code

- The lock state is eight bytes: the pointer at lock+0x6b0, followed by the enable byte at lock+0x6b8. The tracking option sits at lock+0x28 and the sample byte at lock+0x6a0, as in the locks with a 0x470-byte state.
- The reader increments the count at the start of the pointed block with `lock inc`, traps on overflow, and returns the pointer in RAX.
- Four cleanup paths decrement that count and call `0x2ee4040` through GOT slot `0x64e5f88` when it reaches zero. That function releases a value at +0x10 of the block, after two counters.

## Source features that decide the bytes

- The clone is called through `S: Clone`. A direct `Arc::clone` in the closure is inlined in MIR, loses the `noalias` scope and loads the pointer twice.
- The report static is forced by a function that is not generic and lives in another codegen unit. Its acquire load is then inlined only during ThinLTO, after the reply has been forwarded to a register. When the closure forces the static itself, the reply is loaded again from its stack slot. The reads 0x2a430d0, 0x2a50320 and 0x2a55500 compile to the same bytes with either form.

## Limits

- The value behind the pointer is a placeholder; its contents are not modeled. `drop_slow` is bound by its place in the caller and is not compared.
- The names are those of the harness, not of the node. No match of a caller or callee follows from this window.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
python3 -B research/work-items/RE-012-i3921-arc-state-read-2a59e90/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of this command.
