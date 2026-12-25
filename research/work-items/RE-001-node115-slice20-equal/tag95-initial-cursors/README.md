# RE-010 #3914 — Initial tag 95 tree cursor and parent search

Linux x86-64 node #115 l1-shared
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 5bd06cf6ec40dcde29dd57688e24e324adb0bb8d. MIT.

The target FDE ranges are 0x4e55ff0..0x4e56693 and 0x4e5c5a0..0x4e5cc94.
The offsets below are relative to their respective entries.

## Evidence

Change types: non-ui

Proof of change: tag95-descent-guards excluded four impossible jumps
per target. It did not compare both sides of the duplicated length
tests to native Rust for arbitrary loop counts. From repository root
run `bash research/work-items/RE-001-node115-slice20-equal/tag95-initial-cursors/check.sh`.
Runtime logs: offline.log gives versions, two optimized object builds,
full symbol hashes, direct caller bytes, FDEs and every visited instruction.
Target listings use ELF VA (file offset VA minus 4096). Pair rows and
this table use hex offsets from the FDE or compiler symbol. Each row
runs from entry up to the height test or the corresponding panic
location load. Branches reach discontiguous blocks.

| Cursor | Target entry / ready / panic | Rust entry / ready / panic | Input registers target / Rust | Extra ready output |
|---|---|---|---|---|
| same left | 93 / 2b5 / 663 | 93 / 235 / 613 | rbx r14 r10 both | r12 |
| same right | 109 / 423 / 672 | f9 / 3f3 / 622 | rdi r11 rcx / rdx r11 rcx | r15 |
| order left | c6 / 1f2 / 6b4 | c6 / 1e2 / 663 | rbx r13 rbp both | rax |
| order right | 306 / 466 / 6c3 | 2f6 / 434 / 672 | r12 r14 r15 / r15 r14 r12 | rax |

## Implementation and comparison

Inputs correspond to cursor, root or height, and index or initial
height. On null cursor and zero initial height the target separately
copies the root and clears both counters. Its separate length reads
at same +271/+3ed and order +1bd/+424 feed the same unsigned test
as after a positive descent. Rust routes both to one read per side.
An exhausted node follows the parent at +0, reads the old node's
16-bit edge at +13c and compares against the parent's 16-bit length
at +13e. Missing parents take distinct left and right error paths.

Pair decoded blocks until a conditional or exit, comparing ordered
load terms and exact flag inputs. Visit both successors even for
impossible edges. Pair JE with inverted JNE and JB with inverted JAE
by swapping successors. Reassign fresh symbols to distinct register
values across each branch, retaining only equality. Repeated paired
PCs with identical register partitions have identical obligations.
The ready check includes all three input registers plus the extra
node output. No byte masks. Assumes matched inputs and stable readable
memory, no asynchronous changes. Scratch registers, other live values,
faults, panic implementations and surrounding code are outside scope.

Test results: both Rust objects agree. All 145 paired states close.
Each side visits 59 target and 54 Rust instructions including padding.
Regions total 1106 target vs 947 compiler bytes over both functions.
All 200 individual conditional inversions and low displacement bit
flips on either image break comparison. These regional differences
do not sum to whole-function gaps without the other regions. Both
functions remain unmatched (1699 vs 1619 and 1780 vs 1699). No
registration or gate. Next compare successor descent, key/value
addressing and remaining-count updates from the ready exits.
