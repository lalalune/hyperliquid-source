# RE-012 #3927 root chain occurrences without values

Node-runtime, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 5989fcaea63c1a7e79a3f5b99af45693ca2cf7df.
Independent MIT Rust in src/node-runtime/src/cli.rs and
src/node-runtime/tests/interrupted_count.rs.

## Evidence

Change types: non-ui

Proof of change: parse_args used the second option token as a chain
string. For a separate value the string following that token could
then be misinterpreted as the command. The runtime now records that
a second occurrence exists and validates only the supplied values.

Replayed RE-012-node115-cli-version-labels/repeated-pending-chain against
the authenticated ELF. target.log records raw linked VAs, FDEs and slots.
The second long lookup matches before the suffix at 0x1631bf5. A bare
option branches at 0x163a116 past value storage at 0x163a1fa. Both
paths reach 0x163a239 via the common block at 0x163a215. Slot 0x64e1ba8
resolves to 0x1667540. Equal key bytes select 0x166772c and the increment
at bucket end minus eight. Thus the count can exceed the number of
values. After successful recursion (../runtime-missing), callback failure
at 0x165159a escapes before 0x1651a06. A count >= 2 with 0x425 reaches
0x1674f30 via 0x1651a70. Flipping bit one to give 0x427 or reducing
the count to one avoids that rejection. Two bare tokens at EOF take
the missing command path as in the referenced packet at 0x1632f8d.

## Reproduce

From repository root on base with new test, then on the changed tree.
Python 3.12.3, GNU objdump 2.42, rustc/Cargo 1.95.0 debug.

    p=research/work-items/RE-012-node115-cli-command-factory/root-chain/runtime-interrupted-count
    d=research/work-items/RE-012-node115-cli-version-labels/repeated-pending-chain
    python3 -B "$d/replay.py" | diff - "$p/target.log"
    bash "$p/test.sh" base >work/countpre2 2>&1  # expected assertion failure
    bash "$p/test.sh" >work/countpost2 2>&1

Runtime logs: before.log and after.log include versions, hashes and
test output without build chatter. The isolated offline source copy
uses the same lock as this base. No captured execution or chain effects.

## Results and limitations

20/32 wrong results before, 0/32 after. The matrix crosses one or two
interruptions, four spellings, attached or separate delivery and clean
or failing child. Checking the offending child token caught four cases
a category-only check missed. Controls cover a single valid value, an
attached option-like value and double bare EOF. Eight tests passed.
No exact diagnostic formatting, compiled identity, helper closure or
registration claimed. Local key handling and the bare terminator remain
outside this comparison. Next trace the standalone terminator through
the pending-value branch and positional handling.
