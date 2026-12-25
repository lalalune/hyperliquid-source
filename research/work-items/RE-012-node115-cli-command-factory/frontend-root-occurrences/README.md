# RE-012 #3927 | Root String occurrence ordering in hl-node

Component node-runtime, Linux x86-64 #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 14d534a833698b56c584e9e13c5a01e25bcde84c. Independent MIT edits in
src/hl-node/src/cli.rs and src/hl-node/tests/root_occurrences.rs.

## Evidence

Change types: non-ui

Proof of change: two supplied --key values used to reject before child
parsing, while a bare occurrence before a supplied one gave missing value.
The scanner now records both forms and defers rejection. Synthetic strings
only. The matrix crosses three first forms with three second forms and
five outcomes (ordinary child, two help exits, unknown switch, bad style).

Runtime logs: target.log extends ../frontend-interrupted-child/trace.py.
Linked ELF VA 0x564dd11 loads the three bytes at 0x92ab2c. The constructor
stores 0x424 at 0x564dd44 and loads table 0x64aab18 at 0x564dd9d.
Registration at 0x564de16 resolves to 0x1638840. Slot +40 resolves to
0x564e0f0, unlike +24. This String callback returns the success sentinel
even for empty input (zero length skips allocation). The shared parse
path records bare and attached occurrences at 0x163a239 and increments
an equal bucket at 0x1667736. See also RE-012-node115-cli-version-labels/
repeated-pending-chain for the common scanner and override settings.
Child non-success at 0x1633e6d bypasses 0x16343d1 as traced in ../root-chain.
Thus only a successful child reaches the parent's count test at 0x1651a06.
One occurrence passes, two fail, flipping mask 2 permits both.

## Reproduce

From repository root with Python 3.12.3 and rustc/Cargo 1.95.0, run
the fixture on base with just the new test and packet, then after the
source edit. The script builds locked offline runtime dependencies and
compiles the actual CLI module as an isolated debug library with rustc.

    p=research/work-items/RE-012-node115-cli-command-factory/frontend-root-occurrences
    python3 -B "$p/trace.py" | diff - "$p/target.log"
    bash "$p/test.sh"

Test results: before.log records 39/45 mismatches and 18 passing tests.
after.log records 19/19 passing including zero matrix mismatches. Initial
harness E0432 corrected by re-exporting node_runtime for root_chain.
Logs include source and lock hashes. No captured execution, command
execution, byte matching, masks or gate requested. Ordering of simultaneous
invalid parent options remains unknown. Next compare the command-only
runtime parser with the same occurrence and child error paths.
