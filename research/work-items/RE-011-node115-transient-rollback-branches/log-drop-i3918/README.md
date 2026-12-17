# RE-011 #3918 · checkpoint cleanup helper

Component evm, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base e8973fd0bec889d0b6cc488e1b7a98df35f57593 recorded the edge in
sstore-journaled-db without a registered body at this VA.

## Reproduce

From root, with work/ available, run
`python3 research/work-items/RE-011-node115-transient-rollback-branches/log-drop-i3918/check.py >work/log3918.out`
and compare stdout with offline.log. Versions in log, exact flags in check.py.
Independent MIT standalone Rust comparison in
src/node115-transient-rollback-branches/comparison/log_drop.rs, no Cargo
dependencies. Neither ELF is executed. The ABI experiment stays outside
the safe library. Pointer validity and normal callback return are premises.

## Findings and registration proposal

The rollback landing path advances by 80 and calls this helper at
0x29712ac. ELF VA [0x29ed2b0,0x29ed2e9), text file offset VA minus
4096, covers the full FDE through the indirect tail jump. A nonzero
first word triggers a release of word one with size word zero shifted
left five and zero flags. The tail call uses table word three, slot
+32 and passes row+48 and words four and five. Topic and log names
are inferences. See offline.log for raw disassembly and RELATIVE row.

Propose release_log for evm implementation review, compiler.hex offset
0, 57 bytes, details in records.json. Two rustc -O objects differ from
target at offsets 27..30 inclusive before linking. GNU ld places the
GOT at 0x64df4a0 with symbol 0x635de30. Both linked outputs match
57/57 without masks or padding. The GOT is checked against the relocation
addend at zero load bias. Moving the slot breaks text equality. Changing
the addend alone escapes text comparison and fails the separate GOT check.
Each single-byte bit-zero mutation and truncation fails. No dependency
bytes requested. Allocator implementation, dynamic dispatch identity,
unwind ABI and whole-node equivalence remain open. No gate requested.
Next connect forward log cleanup to the journal cut in the safe model.
