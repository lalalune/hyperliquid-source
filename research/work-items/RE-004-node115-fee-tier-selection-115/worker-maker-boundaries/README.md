# RE-004 #3913 — maker threshold selection through the unsplit worker

Fees, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 44b063abdcc9ff328381fc18868a5cc59cb3bd03. Static only.

## Reproduce

From the root, Python 3.12.3 and rustc 1.95.0, checked-in Cargo.lock

```sh
d=research/work-items/RE-004-node115-fee-tier-selection-115/worker-maker-boundaries
python3 "$d/replay.py" | diff - "$d/cases.txt"
CARGO_TARGET_DIR=work/fee/build cargo test --locked --offline --manifest-path src/node115-fees/Cargo.toml
```

## Evidence

Change types: non-ui

Runtime logs: cases.txt gives ELF VA bounds and body hashes, raw slices,
denominator, maker input, then either a dash for no group or tag, day,
four rate bits, level bits and factor bits in decimal. offline.log gives
target digest and Cargo summaries.

Proof of change: refresh-worker supplied selector returns. This replay
interprets 0x5b359e0 from entry to return, following 0x5b35b43 into
0x54c2af0 including the actual 0x3674670 reader, date helper via
0x64e0aa0 and deque search at 0x4551c20. The synthetic wrapped deque
holds yesterday at slot 3 and today at slot 0. Today's 99,999,999 and
yesterday's taker 10,000,000 do not qualify for maker rebates.

## Implementation and comparison

src/node115-fees/tests/worker_maker_boundaries.rs compares select_batch
on the equivalent logical history and a single master. Parent
selection_emu.py supplies map misses, spot row lookup and fresh vector
storage. The worker list allocation is also synthetic. No VIP, stake,
trial, perp, sub-account or split. The two MM rows are synthetic.
Products choose nearby inputs only. All expectations come from target
instructions including unsigned JAE at 0x54c3498, reverse row traversal,
both add-rate blends and the worker's retained group. At denominator
1700 the first rebate starts at 1, the second at 8. Two zero-denominator
cases reach the last row. Large cases include 2^53+1, 2^63+1 and u64::MAX.

Test results: 182 crate tests passed. All 36 cases matched including
nine empty and 27 singleton groups. The initial tally accidentally
included a negative control as empty. It was corrected after checking
the non-comment rows. Mutating JAE to JA loses the second rebate at
5,000,000 of 1,000,000,001. Reading cutoff instead of add removes the
group for that input.

## Results and limitations

No compiled comparison, normalization, registration, relocation closure
or gate. No inference about all floating-point environments or actual
configured fractions. Next check reduction of nonempty worker groups
into driver writes and preservation of owner versus record address.
