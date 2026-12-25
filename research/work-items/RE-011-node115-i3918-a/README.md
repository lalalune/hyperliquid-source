# RE-011 #3918 – LOG3 and LOG4 frame effects through the EVM journal

Can Rust preserve the refusal order, gas and memory mutations of the two
listed opcode handlers while emitting logs through src/evm? Component evm,
Linux x86-64 #115 artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Checkout bf0aa906413e5f939677e90712503e713629347f. Independent MIT Rust.

The supplied lalalune #3918 acceptance scope remains valid locally.
RE-011-i3918-executor-l1-wiring already covers builder log scanning and
executor.rs now handles several formerly missing precompiles, but still
reports KZG unsupported. interpreter.rs around line 945 pops topics before
range and gas checks. That loses the target's intermediate failure states.
No hosted issue lookup or independent issue status verification was available.

## Evidence and interpretation

RE-011-node115-opcode-tables names the slots. Replay checks the actual
RELATIVE references from 0x6485ef8 + 8 times opcode A3/A4 and the resize
slot 0x64e6de0, and checks the three FDE bounds against work/index.
The catalogue seed list is empty. Static inspection used GNU binutils 2.42.

    objdump -Mintel -d --start-address=0x43309e0 --stop-address=0x4330e9c artifacts/node/115/hl-node
    objdump -Mintel -d --start-address=0x43301c0 --stop-address=0x43306f9 artifacts/node/115/hl-node
    objdump -Mintel -d --start-address=0x45244c0 --stop-address=0x452465e artifacts/node/115/hl-node

At 0x43309f1 the byte at +0x1a8 gates status 0x28. The count at +0x30
drops by two before the length high limbs are tested. At 0x4330a5f and
0x4330a71 the products use schedule offsets 0x30 and 0x38. LOG4 checks
the latter's top two bits before shifting at 0x433025a. The debit at
+0x188 precedes the zero length bypass and offset check. The later
0x4330b7f and 0x4330bbd tests require three remaining topics. I interpret
0x20/21 as distinct dynamic and expansion gas failures following
evm-log-opcodes-115. The resize store at 0x45245bb also applies on the
shorter path from 0x452456c. A grow-only draft failed retained case 1464
with length 21995 instead of 2259. The corrected implementation resizes
to the exact length even when logical word growth shortens the cell.

## Replay from repository root

    p=research/work-items/RE-011-node115-i3918-a
    bash "$p/replay.sh" > work/i3918-replay.log
    diff -u "$p/offline.log" work/i3918-replay.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)

Python 3.12.3, rustc and cargo +1.95.0, offline locked local evm, two jobs.
make doctor ran. make verify passed artifact/import checks then failed on
the existing tools/elf_index.py packet digest. No captured code runs.

## New result and limits

evm-log-opcodes-115 already reconstructed these paths in Python. This adds
a Rust frame implementation linked to evm U256, EvmStateAdapter, Journal
and Log. check.py uses the prior deterministic input generator (including
its model for selecting edge gas) and retained cases.tsv as the external
oracle for status, gas, stack depth, words, cost, cell length and log count
delta. All 389 ordinary LOG4 rows agree, including 40 memory gas failures.
The sample stride misses LOG3 here. Eight separate hand-derived LOG3 checks
exercise empty offset bypass, width, exact charges, word rounding and late
underflow. Rates are test inputs. Address, reversed stack topics and padded
data are checked against input-derived expectations. Journal rollback is
a local integration check. Static flag, gas and topic corruption of case 4
each break comparison.

Only bounded fixtures are supported. Excludes panic and allocation failure
rows, allocator internals, raw record layout, existing journal contents,
dispatch base gas and transaction/block execution. No production wiring,
identity comparison, registerable windows or gate change.
