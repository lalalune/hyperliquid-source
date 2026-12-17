# RE-008 #3928 | How does an exact key choose the reward rate input?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `ad04c39896fe32dae0b6c11983b02442ab2550b7` has [epoch selection](../epoch-reward-selection/README.md)
and the [rate calculation](../../RE-008-node115-reward-rate-emulation/README.md).
The latter takes a flag and a denominator separately. Following the input
in #11312, `StakingView::stage_reward_rate` derives both from one lookup
and resolves stake using the independent history clock.

## Observations and interpretation

[static.log](static.log) retains ELF VAs, selected bytes and instructions,
direct edges, one RELATIVE slot and SHA-256 of seven complete unwind
extents. The script checks the header against the actual FDEs and decodes
from each start. No byte masks. Field names describe their use here.

* At 0x22ed92d the dword at owner +0x80 must equal 1, otherwise R8D
  clears. The search key is the qword at +0x88. For +0x590 unequal to
  2^63, 0x22ed9ea calls 0x45547e0. The wrapped and contiguous searches
  compare unsigned keys with stride 16. AL bit 0 set or RDX at least
  length (+0x5a8) leaves R8D zero. For a hit, add head (+0x5a0), subtract
  capacity once if needed, then read the second word at base (+0x598)
  plus 16 times the physical index plus 8.
* The 2^63 arm searches a tree. Null root and exhausted height miss.
  At 0x22ed99a the comparison against node +8+8i produces 1 for greater,
  0 for equal, 255 for less. Greater continues the scan. Less descends
  via +0xc0+8i, as does exhaustion at i = length. Equality branches to
  0x22eda26 with RDI = −0x60−8i, selecting node +0x60+8i. Both variants
  load R9 and set R8D to 1 at 0x22eda29..32. Misses leave R9 irrelevant.
* 0x22eda47 calls through 0x64e4f40 to 0x3c3f780 with staking at
  owner +0xd88. Stack +0x1a8/+0x1b0 saves the pair. RDX at 0x3c3f938
  points to stack +0xa0 whose second word points to this pair. The
  unsigned stage bucket advance flag goes to argument two +0x20.
  On advance, 0x422c363..371 loads RSI/RDX and calls 0x3c38360.
* 0x3c3837d resolves staking +0x48 at the stored clock (staking +0x80).
  An absent predecessor returns EAX=0 at 0x3c383ca. With a predecessor
  and the flag clear, 0x3c38394 returns EAX=1 and XMM0=+0.0. A set flag
  reaches 0x434f110, summing all current stakes. Overflow or a zero word
  gives +0.0. The hit word in R14 feeds the divisor at 0x3c384fb via
  0x3c3849f and 0x3c384d8. The period is staking +0x2b8.

## Offline checks

From the repository root with Capstone 5.0.7 and Rust 1.95.0 installed

```sh
p=research/work-items/RE-008-node115-staking-crate-map/epoch-rate-input
s=src/node115-staking
export CARGO_TARGET_DIR="$PWD/work/epoch-rate-target" CARGO_INCREMENTAL=0 CARGO_PROFILE_TEST_DEBUG=0
python3 -B "$p/static.py" | diff -u "$p/static.log" -
rustfmt +1.95.0 --edition 2024 --check "$s/src/snapshot/membership.rs" "$s/tests/epoch_rate_input.rs"
cargo +1.95.0 test --offline --locked --manifest-path "$s/Cargo.toml" --test epoch_rate_input
cargo +1.95.0 test --offline --locked --manifest-path "$s/Cargo.toml"
bash "$p/controls.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) records the missing method with only the test
added, focused results, suite summaries and assertion failures for seven
temporary source changes. The controls relax tag equality, use a predecessor
for each reference variant, read the key as payload, use minimum stakes,
shift the history clock back one and collapse a missing reference into
a missing epoch. Expected nonzero rate bits reuse `ratio_one`,
`ratio_above_one`, `floor_above`, `empty_deque` and `period_one` in
`tests/reward_rate_115.rs`. The sum for the second case splits 3 into 1+2.

This models the pre-capture read on a triggered stage with a nonzero
period and valid sorted unique keys. The test includes physical wrap,
zero payload, empty map, overflow, missing epoch and anchor+2000 ± 1.
A zero payload and a miss share the final rate, so their distinct paths
rest on static evidence. The reference units, producer, other callers,
malformed storage, return cleanup and end-to-end tick remain outside
this slice. No captured execution, new emulation or equivalence claim.
