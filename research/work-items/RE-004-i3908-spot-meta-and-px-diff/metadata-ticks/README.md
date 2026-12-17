# RE-004 #3908 metadata-dependent price ticks

Component `assets`. Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working base `c11e06ce6e7d960305f5fbcb99dfb28c61a6df70`.
MIT Rust implementation in src/node115-assets/src/meta/relative.rs with
shared pair validation in meta.rs. Cargo.lock and dependencies unchanged.

## Reproduce

From repository root with work/ present, run

```sh
cargo test --manifest-path src/node115-assets/Cargo.toml --locked --offline
python3 -B research/work-items/RE-004-i3908-spot-meta-and-px-diff/metadata-ticks/replay.py
```

The script builds the crate offline in release mode and compiles probe.rs
with rustc --edition=2024 -O against that rlib. Only reconstructed code runs.
Versions and fixture stream hashes appear in the logs. No target execution.

## Evidence

Change types: non-ui
Test results: tests.log records the five new tests and existing suite.
On the base with only tests/relative.rs added, the same cargo command
with --test relative fails with E0599 for both missing methods on both types.
Proof of change: the parent harness used a fixed divisor boundary.
The integrated methods now select the divisor on the shifted, rounded,
clamped price. See ../relative-operands for four authenticated call edges
and compiled constants. comparison.log records .eh_frame extents,
SHA-256s, bytes and branch operands in ELF VAs. For each pair the script
compares all instruction bytes except four-byte RIP displacements, for
which it requires identical resolved destinations. Each pair rejects both
a changed instruction and a redirected final call. These are target twins,
not extra Rust windows.

- 0x2891e00 and 0x5a00e70 call 0x2891f50 and 0x5a01110.
  After five-digit selection the 10,000 split checks namespace (+0x50)
  and local range (+0x10), then loads size precision (+0x1d, stride 32).
  Values above six take the subtraction failure. The smaller of the
  significant-digit scale and 10^(6-size precision) wins.
- 0x2891cb0 and 0x5a00fc0 call 0x2892150 and 0x5a01310.
  The first call through 0x64e6a78 resolves to 0x3d1a200. Pair validation
  precedes base-token membership. A hit returns 1000 even for tiny inputs
  and bypasses token validation. A miss checks quote then base, subtracts
  base size decimals from quote wei decimals (stride 344, +73 and +72)
  and caps by the resulting power. Overflow leaves the scale unchanged.
- In all four callers the set flag negates the difference and advances
  the integer quotient even for aligned prices. Checked product fallback
  and saturating product agree including the lower bound of one. Positive
  infinity falls to one before division while finite out-of-range values
  saturate. We name the flag by its effect without assigning a book side.

Runtime logs: comparison.log includes 188,496 comparisons of both divisor
and final price. The independent oracle uses the prior RE-001 instruction
models in tools/spot_scale_select_1310_115.py after checking every subject
and helper instruction. Perp uses the same threshold rule with its own
decimal cap. Exact binary64 ratios implement half-away rounding and
arbitrary-precision remainder arithmetic checks the product. Inputs cover
51 prices including both neighbors of every threshold, seven differences,
two flag values, all seven perp precisions, all 256 nonnegative spot
differences and fixed ticks. Negative tests cover malformed metadata.

## Limits and next question

The crate maps native panic paths to MetaError. The callback supplies
valid membership, excluding corrupted map indices and native hash layout.
Probe results compare against static models. No ABI or machine identity
claim for the new methods. Exploratory separate layout candidates for
0x2891f50 (510 vs 507 bytes) and 0x3d1a200 (191 vs 180) did not match.
No registration or gate requested. Next resolve the multi-entry table
calls 0x47172c0 and 0x3ed2180 and validate the found-index bound.
