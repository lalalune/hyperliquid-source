# RE-009 #3923 ABCI history deque exception dispatch

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at 185ba8963b0c5bac3a727b9d353e4ee233387505. Static ELF VAs only.

## Reproduce

From repository root with Python 3.12, Capstone 5.0.7, GNU binutils 2.42
and rustc 1.95.0. No linking, Cargo dependencies or captured execution.

    r=research/work-items/RE-017-node115-digest-reference-handoff/demotion-unwind
    python3 -B "$r/tables.py" | diff -u "$r/results.log" -

## Evidence

Change types: non-ui
Runtime logs: results.log records FDE headers, CIE, raw disassembly,
table bytes, hashes and every decoded call-site range relative to its FDE.
Proof of change: ../demotion-deque matched code but left exception
dispatch open. Follow the signed PC-relative augmentation at FDE+17
from .eh_frame (0xca6ed8) to .gcc_except_table. Both CIE encodings
end in 1b 1b. The six ranges at 0x3d3b4c distinguish first-span
failure (+0x7d to +0xec) from second-span failure (+0xad to +0xc6).
Only the former cleanup calls the second-span guard at +0x10d.
Failures during remaining row cleanup at +0xdc and +0xfd take
distinct pads +0xe6 and +0x120. Guard failure takes +0x11a.
The guard's own three ranges at 0x3cf594 route +0x2d to +0x43,
then +0x5c to +0x6e. Action 1 selects the negative filter (7f 00).
Those second-failure pads call through 0x64df4c0, consistent with
Rust panic_in_cleanup. Zero-pad entries cover resume and panic calls.

## Implementation and comparison

Test results: two clean builds of ../demotion-deque/layout.rs with
rustc --crate-type=lib --emit=obj -Copt-level=3 -Clink-dead-code
agree. Rechecked both complete code bodies with the original PLT32
and GOTPCREL rules. Both LSDA prefixes through the type table base
match raw (44/44 and 20/20). No masks. Exclude trailing object zeros
beyond that boundary. All 64 single-byte low-bit flips differ.
Initial symbol selection included trivial generic drops, resolved by
retaining the original nontrivial symbol size condition.

## Results and limitations

No new code windows or gate. Personality implementation, full CFI,
remaining exception data and whole ELF identity remain open. Next
check the nested release at 0x57db080 and its second-map unwind call.
