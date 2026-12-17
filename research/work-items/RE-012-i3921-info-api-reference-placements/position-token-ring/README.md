# RE-012 #3921 Info API tag-two token rings through position price

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 0ebdeaa93aef8f2aee7666af947a9d9b26682c57. Independent Rust in src/info-api/src/position/{cache,caller,account}.rs. No dependency or lock changes.

## Evidence

Change types: non-ui
Proof of change: [prior stop](before.log) becomes product 2000000, balance 666666, margin 500000 and price bits 4622332028046933119.
Runtime logs: [offline Rust and static target](offline.log), [regressions](tests.log).

ELF VAs, text file offset VA minus 4096. Five complete FDEs plus caller slice. Follow position-miss-flags to 0x2c65d16. 0x2a88a20 returns zero for group zero and otherwise forwards state, key, group +88 word, its zero predicate and group index to 0x2a88650. The latter bypasses the cap for +0x378 equal to signed minimum. Otherwise +0x488 must be nonnegative, minus +0x4a8 saturates signed and floors at zero. A zero token unequal to group zero's token takes the diagnostic then zero path at 0x2a88817.

For nonzero tokens 0x4716cc0 selects state +0x3f0 rows of 112 bytes keyed at +88, using 0x4717440 (position-accounts) then 0x3ee69c0 for multiple rows. Even hits require initialized fallback 0x64fd958, guard +80 initially 3. 0x45584b0 searches a sorted ring at stride 32. 0x2a888b1 reads unsigned words +8 and +16, returns zero on underflow after diagnostic, otherwise divides the difference by 100 before applying the cap. After shifting by two, the high multiply and shift implement division by 25 (multiplier ceil(2^66/25), approximation error below 1/25 over this range).

Test results: 661/661 per build including 619 numeric responses. Logical key lists independent of physical wrap, unsigned extremes, overflow and underflow, all key-byte mismatches, collision and replicated suffix with independent hash oracle from position-accounts, bad guard, bounds and range bit flips. Two historical regressions replayed. Protective snapshot stops replace invalid reads and assertion paths. Assume unique sorted keys, returning diagnostics and successful insertion. Diagnostic writes, initialization, cache mutation, tree values and matching zero-token call remain outside this comparison. No compiler byte identity, masks, registration or gate requested. Next recover tree descent at 0x2a88793.

## Reproduce

From repository root with work/ present. Versions and hashes in offline.log. Only independent Rust executes.

```sh
d=research/work-items/RE-012-i3921-info-api-reference-placements
p=$d/position-token-ring
bash "$p/before.sh" | diff - "$p/before.log"
python3 -B "$p/replay.py" | diff - "$p/offline.log"
bash "$d/position-accounts/tests.sh" position-miss-flags/replay position-miss-index/replay
make verify catalogue-check
```
