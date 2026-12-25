# RE-008 node #115: consensus counter record (0x57e7100)

Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Component consensus, issue 3926. Partial packet: one window, changes no gate. Nothing from the node is executed.

## Result (offline.log)

`0x57e7100..0x57e71ad`, 173 bytes, complete FDE. The rebuilt function has the same length and every one of the 137 bytes outside the 9 relocation fields is equal (143 raw-equal bytes in all). verify.py also fills each relocation field from the destination named below and requires the result to equal the #115 bytes; those destinations (GOT slot contents and call targets) are values read from #115, not produced by a link. 173 one-bit corruption controls, two fresh builds identical, and a source edit (`x` to `x ^ 1`) that loses the window.

## Observed

- Arguments: rdi = the counter set, sil = a one-byte counter, rdx = a value passed on.
- Formats the name with alloc::fmt::format_inner (GOT 0x64df6e8 -> 0x141e3a0). The fmt::Arguments template at 0x432ed3 is `0a 'consensus/' c0 00` (one 10-byte literal, one argument); its argument is &counter with the formatter loaded from GOT 0x64ebce8 -> 0x582ad40, the registered ConsensusCounter::fmt.
- Calls 0x4dc29d0 (foundation map entry, registered) with (out entry, set, counter), then 0x4da4020 (foundation Entry::or_insert_with, registered) with (&entry, &name): the closure captures &String.
- Calls the returned value's update through GOT 0x64e0f68 -> 0x1545900 (1041 bytes, not identified) with (value, rdx).
- Drops the name (sdallocx through GOT 0x64df4a0); the landing pad drops it and resumes.
- No direct callers. The function's address is in GOT slot 0x64e5b78, called from 0x2424190, 0x2e16d28, 0x2e16d4a, 0x2e16d67, 0x2e18ad6, 0x2e19b94 (inside the registered HotStuff round advance 0x2e19920) and 0x2e20927.

## Inferred

Source shape: `let name = format!("consensus/{c}"); map.entry(c).or_insert_with(|| New::new(&name)).update(x)`. The map, entry, value and update types are stand-ins with the observed sizes and calling conventions; only this function is claimed.

## Build devices (source/)

- `cc.rs` is a separate rlib holding the counter type and its Display impl: a Display fn defined in the same crate is addressed with `lea`, the #115 body loads it from the GOT (`mov`), one opcode byte apart.
- Entry and or_insert_with sit in module `fnd`, the caller in `cons`, so they land in different codegen units; in one unit LLVM promotes the &String closure argument to (ptr, len) (seen in a trial build outside this packet; not logged here).
- The global allocator calls jemalloc sdallocx with the size (copied from RE-008-node115-block-msg-drop-2df91e0).
- The caller-visible update and the inner map lookup are `extern "Rust"` declarations, so they stay calls that may unwind.

## Reproduce

    python3 research/work-items/RE-008-node115-counter-record-57e7100/verify.py
