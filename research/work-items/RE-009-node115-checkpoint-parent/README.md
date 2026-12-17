# RE-009 · Checkpoint parent directory selection

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3` with local storage changes.

## Which directory does the writer prepare?

The height writer at 0x422f510 and the call at 0x422f221 use the same
slot 0x64e0028 as the core and EVM hub calls at 0x4e33fdc and 0x38b3b70.
All four lead to the complete 210-byte FDE 0x15020f0..0x15021c2.
The reverse path component and remaining path calls precede a UTF-8
check. A missing parent or an error tag of one leaves the original
pointer and length in place. Otherwise the parent becomes the candidate.
The directory predicate at 0x1500a60 can probe metadata twice. On false
the helper requests recursive creation with mode 0777. The process umask
can restrict the resulting permissions. The leaf is not opened here.

The earlier [hub build](../RE-009-node115-db-hub-ownership/records.json)
tests a byte against zero. It differs at offsets 105, 108 and 109.
The [separate binding](separate-binding.json) experiment stored the
parent before matching it. The dword test agreed but 53 other bytes
differed, including the stack placement of the directory options. It
used a single Rust 1.95.0 bin codegen unit, opt-level 3, overflow checks,
ThinLTO, saved objects and the same LLVM folding threshold as this probe,
with cached hub and anyhow inputs. Those results remain negative.

The new probe matches on the parent expression directly and uses
`-Cllvm-args=-two-entry-phi-node-folding-threshold=0` on its binary.
This is a reproducible optimization choice, not evidence of an original
compiler flag. The error-drop and format function references keep the
out-of-line error dispatch observable, following the existing
[record writer fixture](../RE-001-node115-foundation-record-writer/main.rs).

## Comparison and scope

186 bytes agree raw and all 186 non-relocated bytes agree. Five GOT
operands and one direct call are checked against their actual destinations.
The verifier rechecks the 115-byte directory error, 19-byte path display
and 58-byte error formatter without registering those again. All 402
byte positions across the four bodies are challenged. The log and
records retain the exact message template, object bytes and bindings.

The Rust predicate is 221 bytes versus 291 at 0x1500a60 in this build.
The error drop is 179 versus 209 and one message constructor is 100
versus 110. Equality of those callees, all unwind tables and the linked
binary remains unproven. Only the shared parent helper is new, attributed
to its checkpoint and hub callers. No exclusive ownership or milestone
is claimed.

## Evidence

Change types: non-ui

Test results: Run `bash research/work-items/RE-009-node115-checkpoint-parent/check.sh`
at the repository root with Rust 1.95.0, the locked crates cached and
Capstone 5.0.7.

Proof of change: [Offline replay logs](validation.txt) cover the synthetic
nested checkpoint, repeat, Unicode, trailing separators, root, leaf and
a regular file blocking creation. An invalid UTF-8 parent is not reachable
from a valid Rust string on Linux. The verifier checks the instruction
and branch statically. No captured node or user checkpoint was run.
