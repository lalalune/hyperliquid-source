# RE-004 #3908 — staged quantity insertion and duplicate sequences

Assets, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 3e2d6f3c910ff57014083ccea2fac25f1dec686d. MIT implementation in
src/node115-spot-scalar-conversions/src/lib.rs.

## Reproduce

Run bash research/work-items/RE-004-node115-spot-amount-batch-handoff/account-upsert/replay.sh
from root. Versions, lock and input hashes, raw disassembly and results
in offline.log. Default linker, static Capstone analysis and local Rust only.

## Evidence

Change types: non-ui
Proof of change: initial-queue stopped at staging. SideTwoStore::store_quantity
now commits the 104 bytes into a resolved account.
Runtime logs: offline.log
Test results: 3072/3072 per optimization level plus 2048 removal regressions
per build and 11 Cargo tests.

ELF VAs, text file offsets subtract 4096. See initial-queue for the
0x2d37132 call and argument staging. In FDE 0x2d2e170..0x2d2e979,
0x2d2e3b2 and 0x2d2e3ba resolve the account. With the high-bit-only
descriptor and length below 32 the old tree is collected by 0x237a500
before insertion, using the same absent-byte condition as tree-demotion.
The ring lookup 0x24cd630 returns nonzero on miss. Only this result
AND unsigned length >=64 takes the 0x23a94f0 conversion, then the
tree path. Otherwise 0x24bfeb0 inserts a 112-byte row on miss.
The registry already attributes this insert to rust-alloc. A hit wraps
head plus position and skips eight key bytes. Tree lookup compares
unsigned keys, follows children +1248 and selects values +96+104*i.
Both hits converge on 0x2d2e83a, replacing six vectors and one qword.
A vacant tree slot goes to 0x26de500 which increments the length at
0x26de615. Successful return at 0x2d2e8fe.

## Implementation and comparison

Seed 3908. Interpret the search bodies, wrapped hit addressing and
replacement stores on synthetic words. Model the decoded unsigned
gates and successful helper effects logically. Check vacant tree
positions independently by rank. Compare variant, length and every
key and value at opt 0 and 3. Includes 1163 split searches, 42
internal hits, 640 demotions including 128 corrupt niche truncations,
192 promotions and 192 large-ring replacements. Reading 32 inclusively,
promoting on a hit or delaying promotion through 64 contradicts
128, 192 and 64 observed Rust variant bytes respectively.

## Results and limitations

Assume unique ordered keys, successful allocation and resolved outer
store. Collection, insertion and tree balancing inferred at the logical
level. No allocator, physical layout equivalence, unwind, compiled
comparison, normalization, registration or gate. Next join counter
saturation, staging, heap and store on repeated side-two records.
