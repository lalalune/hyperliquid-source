# RE-012 #3927 | Root option interruption across names

Component node-runtime, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 636ff1690a76a3f7c0949f56b1ac18a05c581f4b. Independent MIT changes
in src/hl-node/src/cli.rs and tests/cross_options.rs.

## Evidence

Change types: non-ui

Runtime logs: target.log records selected linked ELF VAs, FDE ends and
raw bytes. Both root constructors zero the three count discriminants
(+32, +48, +64) at 0x564d7ef and 0x564db64. The 0xf8 byte prefix
passes via stack +0x710 to +0x60 before the 0x1d0 copies. Both records
register at 0x1638840. Field correspondence assumes the existing option
layout in this task. Replay ../runtime-root-occurrences/replay.sh for
the scanner, registration, lookup miss and equal-name increment.
0x1631290 bypasses consumption of the new long token. 0x163a239 counts
the bare occurrence independently of its values. The child error exit
at 0x1633e6d bypasses parent validation at 0x16343d1.

The validator loads value length from bucket end minus 16 at 0x165019f.
Following the three unset constraints reaches 0x1650c72. Zero falls
through to 0x16725e0 with diagnostic at 0x43cc1b. Inverting JNE to JE
in the branch model reverses both zero and one decisions. Thus a
successful child with a bare option and a supplied different option
leaves the first present with zero values. Supplying that first option
again gives one value and two occurrences, rejected at 0x1651a06.

## Reproduce

Repository root, Python 3.12.3, rustc/Cargo 1.95.0 debug. Use this
packet and test on base before applying the parser change, then repeat.

    p=research/work-items/RE-012-node115-cli-command-factory/frontend-cross-options
    bash "$p/../runtime-root-occurrences/replay.sh" | diff - "$p/../runtime-root-occurrences/static.log"
    python3 -B "$p/trace.py" | diff - "$p/target.log"
    bash "$p/test.sh"

Proof of change: before.log records 16/30 mismatches across five forms
and six continuations plus failure on separate --other. after.log shows
zero mismatches, including the lookup versus attached data controls.

Test results: 19 existing and two new offline tests passed. Logs contain
input hashes. make doctor passed. Base make verify failed on unrelated
tools/gas_auction_price.py packet digest. Base make catalogue-check failed on stale
research/catalogue/components.json. No captured execution, command
dispatch, compiled comparison, normalization, registration or gate.
Error variants are projections. Simultaneous parent failures and EOF
ordering remain unresolved. Next compare the command-only parser.
