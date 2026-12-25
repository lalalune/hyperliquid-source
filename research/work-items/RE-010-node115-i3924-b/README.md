# RE-010 #3924 arm 45 deposit completion lookups

Does each vote_eth_deposit completion bind the right membership probe, and which hits bypass activation before credit?

Main bf0aa906413e5f939677e90712503e713629347f, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The supplied lalalune issue is still relevant (action-dispatch identity false in research/progress.json).
Its triplet lead is stale per RE-010-node115-deposit-vote-entry. RE-009-i3923-deposit-recheck-credit-115
served lookups externally. fees-ledger-maps-115 already examines the spot probe.
New here is the three-way caller binding, including the independent singleton check against
both indexed layouts and a branch comparison spanning multiple markets. No new identity window.

## Replay from root

    bash research/work-items/RE-010-node115-i3924-b/replay.sh

Exact compile and comparison commands in replay.sh. Requires existing work/index/node-115-fde.tsv.
Python 3.12.3, Capstone 5.0.7, pyelftools 0.32, rustc 1.95.0 (59807616e),
GNU objdump 2.42 for inspection. make doctor ran. make verify passed binary and imports
then stopped on the existing tools/elf_index.py packet digest mismatch.

## Static observations

offline.log lists direct calls from each handler through its completion, with ELF VAs.
H is the catalogue address hash at 0x4717440. Its RAX feeds RSI of M or S,
the two registered foundation hashbrown 0.15.2 RawTable finds. RDX points to three
words (key pointer, rows pointer, count) at stack +0x50 or recording +0xd0.
The indexed probe loads an eight-byte bucket index before testing unsigned index
against count. Out of range branches to the logged indirect call through 0x64df620
before row access. Otherwise M uses 152-byte records with 16+4 bytes at +128/+144,
S uses 112 with +88/+104. Both singleton comparisons use the same corresponding
offsets. The probe's conditional pointer return is tested for nonzero.

The market vector pointer/count at state +0x7c8/+0x7d0 moves to +0x1338/+0x1340
in recording. Step is 0x510. Market rows/count/table are +0x68/+0x70/+0x78 within
each element. Spot stays at state +0x3f8/+0x400/+0x408. A hit in any market skips
remaining markets and spot. Spot hit also skips A. All misses reach A through
either entry branch. After the join a fresh zero market count leads to slot
0x64df6a0. Otherwise the caller reloads the vector base for C (0x4472ea0),
even after a second-market hit. A as activation and C as balance credit are
inferred roles from the earlier packets.

## Comparison limits

check.py follows decoded branch targets after the finish guard using manually
identified zero predicates in address order (flag producers logged). Rust independently
short-circuits membership. Each digit denotes empty, singleton miss/hit, indexed
miss/hit respectively (0 through 4). Last digit is spot. Zero to two markets give
155 combinations per copy with two entry outcomes each, including redundant paths.
340 loses its second probe when the market branch is inverted. Substituting the
other probe at each site fails the singleton offset check.

Only selected calls are projected. Assume normal helper returns and unchanged market
count through activation. Stop at credit or the zero-count branch. The static paths
do not demonstrate reachability of every combination, actual hash results, helper
effects, unwinding, emitted records or full handler equivalence. No captured execution.
