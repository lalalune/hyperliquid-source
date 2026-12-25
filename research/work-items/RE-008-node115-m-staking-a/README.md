# RE-008 #3928 · Which matured withdrawals survive balance processing?

Staking, Linux x86-64 #115, artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 45bdeafe4ff102700e1fd6186ba8396f6b380345. Static ELF VAs throughout.

The local #3928 staking assignment remains valid. The staking inventory lists
0x3d5dfb0 as a private callee of 0x3c3b790. The withdrawal queue packet
described the debit, batch 1 used an opaque Paid contract, and the pending
step and withdrawal drop packets left the debit open. The catalogue has
no window starting here. The vote lock at 0x4221ca0 remains 667 vs 668
in its existing packet. Exploratory iteration and argument changes did
not close that gap. Issue authorship and live status were unavailable offline.

## New evidence

The drain calls the pending collector at 0x3c3b87f and the separate debit
at 0x3c3b8c2. The latter enters [0x3d5dfb0,0x3d5e1f8), FDE 0x125d5c4.
The input advances 32 bytes at 0x3d5e010. The tree compares 20 bytes at
row +8 through slot 0x64dfb50 and advances values by 24. The ring calls
0x4556850, checks the result and index, wraps by capacity and addresses
48-byte entries at +24. At 0x3d5e15a the first account word loses the
first row word. Borrow returns to the input advance before the store.
Successful rows advance the output by 32. The result uses the original
allocation and the output distance divided by 32. Cleanup passes capacity
times 32 to slot 0x64df4a0 and resumes at 0x63f0a50.

debit.rs reconstructs the entire operation with a checked subtraction
inside filter_map and an out-of-line generic collector. User, amount and
balance are inferred from the drain and pending update. The other two
account words are opaque. The tests cover empty input, repeated users,
missing keys, exact exhaustion, zero, maximum, insufficient funds,
preserved account tails, output ordering and allocation reuse in both maps.

The complete paid symbol is **595 bytes vs 584**. original-mismatch.json is an
extent-mismatch proposal only. Zero aligned credit. The compiler copies
the row twice before lookup, the target copies it again after success.
Capacity loads, registers, return and cleanup differ, including two
compiler unwind calls versus one. No CFI, LSDA or linked image claim.

replay.py compares the lookup through the debit store (target instruction
indices 31 through 103 inclusive) using explicit register renaming by
live range and branch destinations by instruction index. It checks NOP
mnemonics only, checks calls separately by symbol and target address,
and checks the final output stores and back edge separately. It excludes
the different row staging, prologue, return and cleanup from this structural
test. Corrupting the amount displacement, borrow destination or balance
store displacement must fail. The same build's search symbol matches
489/509 raw and 509/509 after placing five GOTPCREL fields at slot minus
field VA minus four. This helper is already registered. No new exact
window, allocator or runtime proof, full identity or gate change.

## Replay

Linux x86-64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.32, rustc
1.95.0 (59807616e). From the checkout root run

```sh
p=research/work-items/RE-008-node115-m-staking-a
python3 -B "$p/replay.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Use --emit to regenerate body.bin, comparison.json and original-mismatch.json.
The compiler command is in comparison.json. The build uses the MIT
vote-lock packet's object extractor, pending-step allocator declarations
and src/node115-base/src/l1_map.rs. Only the independent Rust test runs
with the system allocator. The inline threshold and import limit are
probe choices. No captured executable runs. make doctor ran. make verify
passed signatures and imports then stopped on the pre-existing
tools/elf_index.py packet digest mismatch. Central catalogue work remains.

## Later result

[RE-008-node115-staking-lock-and-debit-identity](../RE-008-node115-staking-lock-and-debit-identity/)
matches all 584 bytes. The registry reads this packet's candidate.json, so that file now
holds the matching window. original-mismatch.json is this packet's own 595-byte record,
unchanged, and is what replay.py checks.
