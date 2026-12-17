# RE-007 #3916 unwind records for filtered vector collection

Component risk. Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 593b0f0eb84d180e4c1f5194af94517d2edc3015 had matched collector
instructions and left exception metadata open. This checks the shared
common information entry (CIE), both frame description entries (FDEs)
and both language-specific data areas (LSDAs).

## Reproduce

From repository root on Linux x86-64 with the locked packages cached,
using two separate fresh build directories

```bash
set -eo pipefail
d=research/work-items/RE-007-node115-nested-key-iterator-source/collector-unwind
for k in a b; do
  bash "$d/replay.sh" work/uw3916$k | diff - "$d/results.txt"
done
```

This first verifies the entire ../filtered-vector comparison with its
locked ThinLTO recipe and saved Rust object sections. The check reads
the authenticated ELF statically. No target execution.

## Evidence

Change types: non-ui
Test results: Two independent builds agreed on 40/40 raw LSDA bytes and
200/200 placed frame bytes. Five distinct metadata records, zero unmatched.
Proof of change: In ELF VAs the 369-byte collectors at 0x5b90730 and
0x5b918f0 have matching LSDAs at 0x3f9950 and 0x3f9ab4. The middle
ULEB128 interval [191,242) has action zero with a landing pad at +332.
This covers only the loop poll and reserve among eight calls per body.
The first poll, initial allocation, memcpy, error, free and resume have
no local landing pad. Pads 0x5b9087c and 0x5b91a3c test capacity before
passing the pointer and capacity times 32 to the sized free slot.
Runtime logs: results.txt contains toolchain, hashes, raw source, target,
placement VAs and call bytes. All 240 one-bit changes at distinct byte
positions disagree. Exchanging equal LSDA destinations changes both FDEs.
A valid shortened middle interval excludes reserve while retaining the
loop poll and the same total coverage.

## Placement and limits

No masks. The FDE backward CIE distance at +4 is recomputed for the
shared CIE at 0x103d604. Actual PC32 relocations with zero addends bind
FDE +8 to code and +17 to LSDA, and CIE +19 to 0x64efa28. That slot
has a RELATIVE addend 0x5cad7b0. The Rust object refers to
rust_eh_personality through its DW.ref cell. The target role is inferred,
with no independent personality implementation match here. These use
observed addresses. No extra code windows, gate or full ELF claim.
Next test failure arguments and conditional freeing on landing pad entry.
