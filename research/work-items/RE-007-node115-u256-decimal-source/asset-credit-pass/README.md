# RE-004 #3908 assets | From rate setup to asset credit output

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 811f2cac23c8f84fa1f24f42cfe872ba1d933d63 exposed the multiplier,
forwarded bits, slot and drain as independent operations. This adds a
shared CreditPass and per-value AssetCredit in
src/node115-u256-decimal-scale/src/lib.rs. Independent MIT Rust.
Cargo.lock and dependencies unchanged.

## Evidence

Change types: non-ui

Proof of change: [Disassembly and comparison](offline.log) records raw
bytes and FDE bounds at ELF VAs. Text offsets subtract 4096 and rodata
offsets equal VAs. Setup at 2c734d6, 5487f10 and 548b041 takes the
date at +60 and bypasses the loop when +6c is signed greater or equal
(offsets hex). The date is saved at stack+18 for both publication and
entry. The first and third use tag/value +37f0/+37f8 and mode +b9a.
The second uses +4360/+4368 and +170a. Only tag one loads a double.
ADDSD uses -0.000085 at 4592e8. MAXSD chooses positive zero for
unordered input and MINSD caps at 0.1 from 4593e0. Absence yields zero.
Stack+28 (other two +a0) retains the bounded value. DIVSD at 2c73670,
54880a7 and 548b1eb uses 365.25 at 458e58. The product uses the
quotient while the publication record receives the undivided bits.

After iterator calls at 2c736e8, 5488118 and 548b258, [RAX] supplies
the unsigned metadata index retained in R15 or RBX for pair emission
at 2c736bd, 54880f4 and 548b238. RDX becomes RBP or R13. This same
value base selects +98 for the flag, +20 for the publication map,
+0 for [date entry](../credit-date-entry/README.md) and +40 for
pending, cleared on [drain](../credit-tree-drain/README.md). Zero
flag branches after publication and skips both credit and pending.
See [weighted rows](../metadata-weighted-rows/README.md) for scaler
relocations and [credit](../flagged-row-credit/README.md) for carry.
Field names are inferred. The Rust types are logical views.

Test results: Each build matched 4680 synthetic inputs against the
static model with decoded constants, integer sums and binary64 steps.
Checks include signed year crossing, bypasses, NaN, infinities,
threshold neighbors, rejected scaling, forwarded bits, output, pending,
storage and all remaining pairs. 104 inserts crossed the drain threshold.
Using 365 changes 960 adjusted amounts. Forwarding the quotient changes
1120 records. Five tests, 173 instruction checks and seven earlier
replays passed. No captured executable ran.

Runtime logs: [comparison](offline.log), [focused test excerpts](tests.log).

## Reproduce

Linux x86-64 repo root, Python 3.12, GNU readelf 2.42, Capstone 5.0.7,
rustc 1.95.0 edition 2024 opt levels 0 and 3.

~~~sh
set -eo pipefail
p=research/work-items/RE-007-node115-u256-decimal-source
cargo test --offline --locked --manifest-path src/node115-u256-decimal-scale/Cargo.toml
python3 "$p/verify.py" --target artifacts/node/115/hl-node
for d in "$p"/{metadata-weighted-rows,flagged-row-credit,dated-credit-drain,credit-date-shift,credit-tree-pop,credit-tree-drain,credit-date-entry,asset-credit-pass}; do
    python3 "$d/replay.py" | diff -u "$d/offline.log" -
done
~~~

No identity comparison, masks, registration or gate. Only the active
loop path with valid metadata indexes and packed dates is covered.
Iterator internals, diagnostic effects, decode and publication remain
external. Next recover the +20 map's replacement behavior at 2dc53e0
and 4dd2240, including the old value returned in scratch.
