# RE-009 #3923 ABCI history drain exception paths through deque cleanup

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at 075594a5494b2ec231227009f0eda41715235c12. Static ELF VAs only.

## Reproduce

From the root with work/ present, Python 3.12, Capstone 5.0.7,
binutils 2.42 and rustc 1.95.0. Compile only, no Cargo dependencies.

    d=research/work-items/RE-017-node115-digest-reference-handoff
    set -eo pipefail
    for pair in demotion-drain/check.py:drain.log demotion-deque/compare.py:results.log demotion-unwind/tables.py:results.log history-frames/check.py:results.log deque-frames/check.py:results.log; do
        file=$d/${pair%:*}
        log=$(dirname "$file")/${pair#*:}
        python3 -B "$file" | diff -u "$log" -
    done

## Evidence

Change types: non-ui
Runtime logs: results.log records FDE, CIE and exception bytes, code
hashes, caller tails, decoded protected ranges, controls and tool versions.
Proof of change: demotion-drain identified both guard callees but left
their exceptional edges open. FDE+17 selects the table by signed PC
displacement. The two 336-byte drains at 0x5252bc0 and 0x52546f0
share all 48 table bytes and the CFI after augmentation. In each,
failure of the +0xa5 call to 0x52505f0 lands at +0x137, saving rax
in r14 and going directly to the guard setup. Failure at +0xde
(0x585c6e0) lands at +0x114. This path saves the same register,
tests [r12] and skips release on zero. Otherwise it passes [r12+8],
96 times [r12] and zero via 0x64df4a0. Both paths join at +0x13a.

The +0x13d call targets 0x51c0b00 or 0x51c0e20 respectively.
The negative filter leads to +0x14a on guard failure. Normal guard
return passes r14 to the resume stub. Both 317-byte guards share
20 table bytes and identical CFI. Only +0xde has a pad, which
conditionally releases and resumes via rbx without another guard.
These are static dispatch observations. Tree and capacity names are
interpretations from demotion-drain.

## Implementation and comparison

Test results: all five replays matched. Two clean rustc --crate-type=lib
--emit=obj -Copt-level=3 -Clink-dead-code builds of demotion-deque/layout.rs
give the same records. Rechecked both prior complete text comparisons
using their PLT32 and GOTPCREL fields only. See demotion-deque/results.log
for raw text and all call relocations. Applying history-frames arithmetic
to the CIE distance and PC32 references at FDE +8/+17 gives the following.

| Callee | FDE raw | FDE resolved | LSDA section raw |
| --- | --- | --- | --- |
| 0x585c6e0 | 69/80 | 80/80 | 48/48 |
| 0x57e1410 | 53/64 | 64/64 | 24/24 |

These section lengths include trailing zeros. The CIE refers to
DW.ref.rust_eh_personality with an R_X86_64_64 relocation. Target
slot 0x64efa28 resolves to the 0x5cad7b0 FDE. No personality body
identity claimed. Controls reject changes at all 108 caller call-site
bytes, four instruction mutations per caller and single-bit changes
at each compiled frame and CIE byte.

## Results and limitations

Two resolved callee frames, zero raw frame matches. Four caller frames
compared within target only. No new text registrations or gates.
Allocator internals, nested drop identity and dynamic unwinding remain
open. Next compare the 0x52505f0 tree path's cleanup with the direct
guard handoff observed here.
