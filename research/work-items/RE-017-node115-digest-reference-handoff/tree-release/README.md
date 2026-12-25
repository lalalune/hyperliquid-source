# RE-009 #3923 ABCI history tree release on a missing parent

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at 41bad8c77e392ee8abb1e2f68260cdebf10c3161. Static ELF VAs.

## Reproduce

From repository root with work/ present, Python 3.12, Capstone 5.0.7,
rustc 1.95.0 and GNU binutils 2.42. No captured execution or linking.

    set -eo pipefail
    d=research/work-items/RE-017-node115-digest-reference-handoff
    for p in tree-advance tree-release; do
        python3 -B "$d/$p/check.py" | diff -u "$d/$p/results.log" -
    done

## Evidence

Change types: non-ui
Runtime logs: results.log contains build inputs, tool versions, selected
Rust relocations, raw tails, FDE and both call-site tables.
Proof of change: tree-advance identified the loop's iterator calls.
This comparison follows a separate path through the nested values.
At 0x52507b0 and 0x52509f0 the parent loads use offsets 0x160 and
zero. Null takes 0x5250d1c or 0x5250d44. Each arm passes rdi unchanged,
zero edx and a size selected by testing rax. The first selects 0x488
on zero and 0x4e8 otherwise. The second selects 0x400 or 0x460.
The 96-byte difference is consistent with twelve child pointers.

Both calls through 0x64df4a0 precede a reference to 0x64a36e8
and an indirect call via 0x64df830. See history-locations for the
navigate.rs 600:48 interpretation. The FDE at 0x13371a8 selects
0x39bbd0. The 13-byte protected ranges starting at 0x5250d35 and
0x5250d5d take distinct ud2 pads at 0x5250d6e and 0x5250d6c.
The intervening ud2 at 0x5250d6a is the normal continuation of
both unwrap calls. Neither release call has that landing pad.

## Implementation and comparison

Test results: two independent clean builds agree. check.py takes the
history-iterators types and compile-only allocator without its exported
wrappers, then adds tree-advance/layout.rs. The destructor reference
and PLT32 reach drop_key_val. Its branches use rbx instead of r15.
The final 84 bytes match 60 raw and 84 after resolving four GOTPCREL
and two PC32 fields at offsets 21,28,34,61,68,74 with addend -4.
The Rust Location matches 24 raw bytes before pointer relocation.
The LSDA ranges agree relative to the tail for the two unwrap sites.
The tables differ in absolute function offsets. One-bit changes
at each of 84 tail bytes and 48 table bytes were rejected.

## Results and limitations

The Rust helper spans 1737 bytes and the enclosing #115 iterator
destructor spans 1920. No whole-function match, registration or gate.
These findings establish static edges only. Reachability for valid
history and dynamic unwinding remain unknown. Next compare how the
two nested trees release the last ancestor on ordinary exhaustion.
