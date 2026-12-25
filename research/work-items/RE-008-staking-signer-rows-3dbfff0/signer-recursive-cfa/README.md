# RE-008 #3928 · Recursive signer comparisons and call frames

Staking, Linux x86-64 node #115. SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working and Rust reference commit 36a9ba87c2ce006401b263c424cded7d8702e1f5.
Static ELF VAs with exclusive ends. Extends signer-sort-recursion by
checking the actual register calls and the unwind state on each path.

## Reproduce

At repository root with assertions enabled. Uses the parent MIT Rust
probe and bridge and the Rust 1.95.0 sysroot, with eight bridge units
and 16 probe units. The sibling script records toolchain, input hashes
and exact ThinLTO commands. No linker output or target execution.

    make fde-index
    q=research/work-items/RE-008-staking-signer-rows-3dbfff0/signer-recursive-cfa
    bash "$q/../signer-sort-allocation/replay.sh" "$q/stack.py" >work/cfa.log
    cmp "$q/offline.log" work/cfa.log
    (cd "$q" && sha256sum -c MANIFEST.sha256)

## Results

Both builds agree. The object PC32 text references select the records.
The common CIE at 0xca6ed8 matches raw and supplies rsp+8 on entry.
Place the backward CIE distance and signed field-relative text address.
Text uses S-4-P with slot addresses for GOT references. No masks.
Destinations are target-derived. The log preserves raw and target bytes.

| Complete range | Raw equal | Placed equal | Calls |
| --- | ---: | ---: | ---: |
| quicksort 0x42cbe50..0x42cc444 | 1462 | 1524/1524 | 14 |
| median 0x43594f0..0x43595cc | 200 | 220/220 | 6 |
| quicksort FDE 0xe94cb0 | 73 | 80/80 | |
| median FDE 0xe9f0bc | 65 | 72/72 | |

The walker follows both conditional edges, checks equal stack states at
joins and retains a comparator register only when every incoming path
agrees. It assumes SysV preservation of r12, r14 and r15 across calls
and treats the two panic calls as terminal. All 364 reachable quicksort
and 68 median instructions agree with the decoded canonical frame
address. Five unvisited quicksort instructions are NOPs. Saved register
rules are checked at every call against six actual pushes. Quicksort
reserves 152 more bytes and uses rsp+208, including the recursive call
at 0x42cc1af and the panic calls beyond the return at 0x42cc400.
Median pushes rax as additional space and uses rsp+64 at all three
recursive calls and three comparisons.

| Load VA | Register | Calls using slot 0x64dfb50 |
| --- | --- | --- |
| 0x42cbee6 | r14 | 0x42cbeed, 0x42cbf00 |
| 0x42cbfff | r15 | 0x42cc01b |
| 0x42cc20f | r15 | 0x42cc22b |
| 0x4359577 | r12 | 0x4359589, 0x4359599 |

Each changed RIP displacement independently breaks register resolution.
Changed initial stack increments and saved rbx offsets independently
fail the walk for both frames. The three other comparator calls use
the import slot directly. The ELF identifies memcmp@GLIBC_2.2.5.

## Limits

152 additional frame bytes. No duplicate code or CIE registration,
full gate, runtime stack contents or libc implementation claim. The
walker covers only these instructions and CFI forms. The sibling
scratch frame still requires a different compilation layout. Next ask
whether the 257-byte short insertion sort can preserve its complete
text while emitting an 84-byte frame in this caller chain.
