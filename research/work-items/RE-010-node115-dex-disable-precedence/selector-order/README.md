# RE-010 #3920 · Disabled row precedence beyond disableDex

Component dex-registry, Linux x86-64 #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 5eaf8134e56edc0516894241bbf1ee52646a7311.

## Evidence

Change types: non-ui

Test results: Run
`bash research/work-items/RE-010-node115-dex-disable-precedence/selector-order/replay.sh`
from the patched root. Python 3 with Capstone 5.0.7, binutils 2.42 and
Rust/Cargo 1.95.0. Base with regression returns UnauthorizedDeployer for
SetOracle on a validator-disabled row. Patched offline locked debug tests
pass 7/7 including doctests. No captured execution.

Runtime logs: [Offline trace and tests](offline.log) includes FDE,
ELF VA to file mapping, signed table entries, complete instruction bytes
for the selected blocks, and 14/14 altered table edges detected. The table
controls change one displacement bit in memory per edge.

Proof of change: Within 0x2c47660..0x2c4d2e9, R12D retains the raw tag
from 0x2c47690 across calls under the x86-64 SysV ABI. Table 0x60a7a8
selects preparation. On success each listed route sets AL to 1 before
dispatching through 0x60a800 with R14 = i64::MIN.

| Raw | AL write | CL permission selector |
| --- | --- | --- |
| 2 | 0x2c482dd after row lookup and list checks | 9 |
| 3, 15 | 0x2c47941 after 0x2c66560 success and allocation | 12, 20 |
| 4, 5, 14 | 0x2c47a2b after 0x446af70 success | 10, 11, 19 |
| 17 | 0x2c47a2b | nested 0..7 |

For 17, 0x2c48325 compares payload qword +8 against R14+7 (selector 7).
Otherwise a nonnegative word yields 5 and a negative word supplies its
low byte via cmovs. The Rust projection assumes valid nested selectors
from the [name table](../../dex-registry-sub-deployers-115/name-table.tsv).
This identifies permission slots, without asserting raw wire encodings
or proving reachability of every payload.

At 0x2c48356 AL bit zero is set, so a non-Main row (+0x378 differs from
R14) tests +0x468. Nonzero selects 0x178 at 0x2c4836e before the owner
comparison at 0x2c4839a. On the enabled non-owner path CL feeds EDX
at 0x2c48589 for 0x469e170, with failure 0xf4.

## Implementation and limits

src/dex-registry/src/registry.rs projects 0x178 to DexDisabled(current)
for these successful preparations. The integration fixture checks 14
selectors x 4 states x owner/stranger = 112 combinations, including the
existing disable selector. No change to mutation policy, Main, or unknown
PDIs. Other selectors retain prior behavior. No helper closure, compiled
comparison, masks, registration or gate claim. Next determine when
0x2c66730 returns an even flag at result+0x28 for raw 8..10.
