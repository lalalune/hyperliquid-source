# RE-009 #3910 storage | Snapshot ring cleanup on unwind

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
based on 607aa6260f6de59ce3a44ab3f6e5c74f5469ec65. MIT object-only probe
using the installed Rust alloc implementation under its upstream terms.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0 (59807616e,
LLVM 22.1.2), GNU binutils 2.42, Python 3 and Capstone 5.0.7 run

    python3 research/work-items/RE-009-node115-explicit-snapshot-singleton/ring-dropper/verify.py

The script runs rustc --edition=2021 --crate-type=lib -O --emit=obj
probe.rs -o <temporary>/probe.o twice from this directory. It extracts
the complete local Dropper symbol with nm -S and objcopy and reads relocations
with objdump -r. No linking or target execution.

## Evidence

Change types: non-ui
Test results: offline-log.txt includes identical repeat object hashes and
14 rejected single-bit mutations including all five destination fields per body.
Proof of change: the prior accumulator-return stopped at two helper calls.
instructions.txt records ELF VA bytes from worker+0x5b5 to ring entry and
the +0x13c calls in cleanup blocks, including both complete destination FDEs.
Runtime logs: offline-log.txt and results.json with raw byte differences,
full hashes, labels, addresses, sizes and source offsets into dropper.hex.

The two normal loops and the cleanup path agree on block release through
slot 0x64df4a0 and a payload at +24 of each 96-byte record. The outer helper
and Dropper share these direct destinations and the unwind and panic edges.

| Ring | Dropper candidate | Entry | Payload |
| --- | --- | --- | --- |
| 0x25006c0 | 0x24ad060 | 0x24ac690 | 0x24a9b70 |
| 0x24ff0b0 | 0x24ad150 | 0x24ac6c0 | 0x24aa210 |

## Comparison and limits

Propose two rust-alloc dependency registrations. Each has 112/132 raw equal
bytes and 132/132 relocation-qualified. Only four-byte operands at decimal
20, 44, 109, 122 and 128 are qualified after verifying their destinations.
dropper.hex is untouched compiler output. The entry bodies already have
registered comparisons. Do not count them again.

The probe uses opaque records and foreign boundaries, with a local function
to keep payload calls out of line. An initial Vec<u8> field and external
payload call produced a 148-byte Dropper with alignment argument one.
The final model uses the observed zero argument and direct local edge.
Type identity, actual foreign definitions, LSDA, GOT contents and unwind
execution remain open. The complete VecDeque drop glue in this probe
includes buffer release and is 425 bytes. The 341-byte ring helpers leave
that release to their callers. No parent match or gate claimed. Next
implement normal split traversal in the selector and test wraparound.
