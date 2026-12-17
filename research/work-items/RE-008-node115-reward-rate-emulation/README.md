# RE-008: Does the staking reward-rate model match node #115 `0x3c38360` on real inputs?

- Component ID: `staking` (issue #3928).
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (105,896,032 bytes).
- Source commit: repository base `d3251a045`. No reference source was used.
- Claim status: FDE extents, references, constants, instruction bytes and the
  interpreted results are observations. Names such as "reward rate" and
  "rewards enabled" come from the earlier packet
  `RE-008-node115-staking-rewards-and-decay` and remain inferred roles.
- Scope: the emission-rate function `0x3c38360`, its stake fold `0x434f110`
  and the B-tree iterator `0x37c2ef0` that the fold calls, all run on the
  target bytes. The epoch lookup `0x3be6f50` is stubbed. Excluded: the caller
  `0x422c320`, the staging closure `0x3d66500`, distribution, decay and
  execution of the binary.

The `node115-staking` model (`src/node115-staking/src/rewards.rs`) dates from
2026-11-27. Its packet anchored bytes and constants, but no input was ever run
through the target code. This packet runs 250 inputs through the target code
and compares the results with the Rust model. It found one divergence, which
is now fixed.

## Reproduce

From the repository root (Python 3.12.3, NumPy 2.3.5, rustc/cargo 1.95.0):

```sh
p=research/work-items/RE-008-node115-reward-rate-emulation
python3 -B "$p/verify.py"                    # static facts, 250 cases, 7 target controls (~2 s)
python3 -B "$p/verify.py" --cargo            # plus the generated Rust test
python3 -B "$p/verify.py" --rust-controls    # four Rust mutants must fail that test
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

`verify.py` loads the ELF through `tools/x86_115.py`, which rejects any other
digest. It then:

- checks the three FDE extents, the reference census and the constants;
- interprets every case;
- requires `records.json` and the table in
  `src/node115-staking/tests/reward_rate_115.rs` to equal the re-derived results.

`--write` regenerates both files. `offline.log` holds the full run with
`--cargo --rust-controls` and the summary of the crate's `cargo test`.

Interpretation uses the shared `Machine` from `tools/x86_115.py`. The real
bytes of `0x3c38360`, `0x434f110` and `0x37c2ef0` are executed in the
interpreter. The only stub is `0x3be6f50`: it checks its arguments
(`self+0x48` and the epoch word `[self+0x80]`) and returns RAX = 0 or a key
pointer, and RDX = the snapshot value. The shared decoder has no `sqrtsd`
(F2 0F 51). The one instance, at `0x3c3850d` (`f20f51c0`, `sqrtsd xmm0,xmm0`),
is decoded locally after its bytes are checked, and evaluated with Python's
correctly rounded `math.sqrt`. The binary is never executed.

## Evidence

All addresses are linked ELF virtual addresses.

| Item | Observation |
| --- | --- |
| `0x3c38360..0x3c3854e` | 494 B, SHA-256 `c6528660…a6d8`. Only reference: `call` at `0x422c371` in `0x422c320`. No RELATIVE word. |
| `0x434f110..0x434f28c` | 380 B, SHA-256 `4a75a98c…edd4`. Only reference: `call` at `0x3c38460`. No RELATIVE word. |
| `0x37c2ef0..0x37c3118` | 552 B B-tree `next` (length word `+0x40`, leaf `len` at `+0x196`, parent at `+0xb0`, edges at `+0x198`). |
| `0x3c3837d`, `0x3c383ca` | `0x3be6f50(self+0x48, [self+0x80])`; RAX 0 returns RAX 0 (`None`). |
| `0x3c38387..0x3c38394` | `xorpd xmm0`, `mov eax,1`, then `test r15b,1`: rewards bit clear returns `Some(0.0)` before the sum. |
| `0x3c3839a..0x3c38456` | Map at value `+0x10`. `0x8000000000000000` selects the B-tree form (root `+0x18`, height `+0x20`, length `+0x28`, tag = root != 0). Otherwise VecDeque `cap, ptr, head, len` with 40-byte rows split into two slices, tag 2. |
| `0x434f182`, `0x434f1c9`, `0x434f25a` | The fold adds row `+0x20` (VecDeque) or value `+0x8` (B-tree) with `add`/`jb`. Overflow reaches `0x434f288` (`xor eax,eax`); the end reaches `0x434f276` (`mov eax,1`); RDX = sum. |
| `0x3c38465..0x3c38470` | `test r14,r14; setne cl; and cl,al; cmp cl,1; jne 0x3c3853b`: supply 0 or an overflowed sum returns `Some(0.0)`. A zero sum does not. |
| `0x3c38476..0x3c38539` | u64-to-f64 via `0x451210`/`0x450170`. `period/1000.0` (`0x459a60`). `31557600.0/step` (`0x459058`) unless step is +inf (`0x459010`); a +inf result becomes 0. Then `sqrtsd`, `maxsd` 0.015 (`0x4596b0`), `0.015/d`, `x*x*-0.5+x` (`0x459420`), `/steps`. |

Interpretation results (`records.json`, results SHA-256
`a1c43a221fa372f105600615fce4c280c7cfb9fa3aca64d34cbe21fb8208936f`):

- There are 250 cases: 30 named and 220 drawn from a SHA-256 counter stream.
- Map layouts: contiguous VecDeque 85, wrapped VecDeque 49, one-leaf or empty
  B-tree 70, and two-level B-tree 46.
- Results: `None` 11, `Some(0.0)` 59, `Some(+inf)` 22 (period 0), finite
  positive 158.
- Coverage: all 126 instructions of `0x3c38360` ran, 79 of the 101 in
  `0x434f110`, and 89 in `0x37c2ef0`. The 22 that did not run in `0x434f110`
  are the alignment NOPs `0x434f167` and `0x434f207`, plus
  `0x434f210..0x434f253` and `0x434f270..0x434f274`. That block is entered
  inside the B-tree loop only when the iterator state word equals 2.
- All 20 cases with zero total stake (epoch present, rewards on, supply ≠ 0)
  return a non-zero rate. With an empty or all-zero map at a 60 s period the
  result is `0x3eafe5f542c47d95` = 0.5/525960 = 9.506426344208685e-07, the
  50% APR floor. At period 0 it is +inf.
- All 19 cases whose stake sum overflows `u64` return `Some(0.0)`, even with
  rewards on and supply ≠ 0.

Target-side controls each change at least one result. Every patch is applied
in memory, and the original byte is checked first.

| Control | First changed case |
| --- | --- |
| `maxsd` to `minsd` at `0x3c3851b` | `empty_deque`: floor value to NaN |
| `and cl,al` to `or` at `0x3c3846b` | `supply_zero_empty`: 0.0 to the floor value |
| `jne` to `je` at `0x3c38507` | `empty_deque`: floor value to +inf |
| `jb` to `jae` at `0x434f18d` | `zero_stakes`: floor value to 0.0 |
| 0.015 + 1 ulp at `0x4596b0` | `ratio_one`: last bit changes |
| -0.5 to -0.25 at `0x459420` | `empty_deque`: 9.506e-07 to 1.426e-06 |
| one image byte flipped | SHA-256 mismatch |

## Implementation and comparison

Before this packet, `reward_rate_per_step(.., total_staked_wei: u64, ..)`
returned `Some(0.0)` when `total_staked_wei == 0`, and the sum it was given
could not express overflow. The target returns `0.5 / steps_per_year` for a
zero total, and `Some(0.0)` only when the rewards bit is clear, the supply is
0 or the checked sum overflows.

Changes:

- `src/node115-staking/src/rewards.rs` adds `checked_epoch_stake_total` (a
  `try_fold` with `checked_add`, the role of `0x434f110`).
  `reward_rate_per_step` now takes `total_staked_wei: Option<u64>`, and the
  zero-total shortcut is removed. The curve arithmetic is unchanged.
- The in-file unit test now asserts the target value for a zero total and
  `Some(0.0)` for overflow.
- `lib.rs` re-exports the new function. No other crate calls these functions.
- The new test `src/node115-staking/tests/reward_rate_115.rs` checks all 250
  generated rows bit for bit (`f64::to_bits`), plus one readable test of the
  two corrected rules.

Results:

- `cargo test --offline --locked` on `node115-staking` passes, including
  2/2 in the new test. `cargo clippy --all-targets` reports no warnings.
- With the pre-change `rewards.rs`, the new test does not compile, because
  the old API has no checked sum.
- Rust controls (`--rust-controls`) copy the crate into `work/`, apply each
  mutant and require the generated test to fail. All four fail with exit 101:
  - restoring the zero-total shortcut;
  - a saturating sum in place of the checked one;
  - dropping the `0.015` floor;
  - `annual * (1/steps)` in place of `annual / steps` (1-ulp differences).

No byte-identity claim is made; this compares input/output behavior only.

## Results and limitations

- 250/250 cases agree bit for bit between the #115 bytes and the corrected
  Rust model. The pre-change model disagreed on every zero-total case (20)
  and could not express the 19 overflow cases.
- The B-tree cases cover an empty tree, one leaf with up to 11 entries, and
  one root key over two leaves. Deeper trees were not exercised.
- `0x3be6f50` is stubbed. Which epoch it selects, and its failure modes, are
  not covered. The value layout (map at `+0x10`) comes from the reads at
  `0x3c3839a..0x3c383bc`.
- Downstream effect is not established. The only caller, `0x422c320`, looks
  up the same snapshot again (`0x422c396`) and stages per-validator amounts
  with this rate. Whether a zero total can coincide with non-zero staged
  amounts was not analyzed.
- The interpreter is not a CPU. Agreement with natively compiled Rust on 250
  bit patterns supports both, but the interpreter's own flag and SSE models
  are those of `tools/x86_115.py`.
- No progress gate is requested.

Next question: what do the reserve-capped staging closure (`0x3d66916..0x3d66a5b`)
and the decay loop (`0x422a7a0..0x422a804`) return for the same kind of
target-run vectors? The Rust models are `stage_validator_rewards` and
`apply_decay_staking_step`.
