# RE-010 #3913 · Which perp windows count toward daily fees?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Fees source and parent packet reviewed at `75e1a2b8528da93bb8ee6b3820112d01a374fcdc`.
The parent listed the set but left filtering to callers. This recovers the filter
in `src/node115-fees/src/selection.rs` and exercises it in `tests/tier_selection.rs`.

## Evidence

Observed ELF VAs in [static.log](static.log), with caller and lookup context in
[the parent records](../records.json). The account selector called at
`0x5b35b43` and exchange driver both compare byte +0xb9a to 2 at
`0x54c2e44` and `0x54c7d45`. Other values jump directly to inclusion.
The second selector at `0x54c4864` uses +0x170a and the same predicate.

* In mode 2, unsigned DEX qword +0x50 must be at most 60 for the bit
  test against `0x1ca0100000040001`. Set bits are 0, 18, 44, 53, 55, 58, 59, 60.
  Values above 60 cannot alias those bits modulo 64.
* Both misses reach an add of -108 and unsigned comparison below 2
  (`0x54c2feb`, `0x54c7d8a`). Only 108 and 109 rejoin the included path.
  Otherwise `0x54c2e1b` and `0x54c7d94` preserve the accumulators and
  advance by 0x510, skipping the account lookup and 14-day call
  `0x54c2fa9` or the exchange call `0x54c7d68`, respectively.

Inferred names follow the parent. Apply `tier_perps` before reading windows.
The existing sums still accept prefiltered inputs. The test uses synthetic
windows for words 60, 61 and 108. Skipping 61 drops total 10 to 9, below the
VIP cutoff 100000 / 10000. Maker volume stays 5 while half the exchange
basis drops from 6 to 5, so the add rate becomes -0.000125 and 8000 units
earn one rebate unit. A separate excluded row would overflow if read.

## Reproduce

From the repository root after `make index fde-index`. The static excerpt
omits symbolic suffixes and unrelated instructions. FDEs are unwind ranges.

```bash
set -eo pipefail
bin=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $bin" | sha256sum -c -
sha256sum "$bin" src/node115-fees/{Cargo.lock,src/selection.rs,tests/tier_selection.rs}
cargo +stable -V
rustc +stable -V
objdump --version |head -1
grep -E '^0x(54c2af0|54c4510|54c7b10)\b' work/index/node-115-fde.tsv
objdump -dwMintel --start-address=0x54c2af0 --stop-address=0x54c870b "$bin" |
  awk '$1 ~ /^54c/ && (($1 >= "54c2e1b:" && $1 <= "54c2e70:") ||
    ($1 >= "54c2fa4:" && $1 <= "54c2fa9:") ||
    ($1 >= "54c2feb:" && $1 <= "54c2ff9:") ||
    ($1 >= "54c4860:" && $1 <= "54c488a:") ||
    ($1 >= "54c4a0b:" && $1 <= "54c4a19:") ||
    ($1 >= "54c7d13:" && $1 <= "54c7d97:"))' | sed 's/ <.*//'
export CARGO_TARGET_DIR=$PWD/work/3913/target
cargo +stable test --locked --offline --manifest-path src/node115-fees/Cargo.toml -q --test tier_selection tier_perps -- --test-threads=1
cargo +stable test --locked --offline --manifest-path src/node115-fees/Cargo.toml -q
rustfmt +stable --edition 2024 --check src/node115-fees/{src/selection,tests/tier_selection}.rs
```

* [Baseline](baseline.log) passed 16/16 on the reference with the first
  test command ending at `tier_selection`. To reproduce [before](before.log),
  append this adapter and the two new tests (patched test file from line 1065)
  to the reference test file and run the focused command. Both fail. This
  models supplying every window to the old API, which had no mode input.

```rust
fn tier_perps<T>(_mode: u8, rows: impl IntoIterator<Item = (u64, T)>) -> impl Iterator<Item = T> {
    rows.into_iter().map(|(_, row)| row)
}
```

* Extending `108..=109` to `108..=110` in the new helper fails one of two
  tests ([mutant](mutant.log)). Restoring it passes [both](after.log).
  Stable Cargo and rustc 1.97.1 passed 116/116 crate tests and formatting.
  Logs include exit status. The integration owner runs pinned 1.95.0.

Static only. No node execution, ABI or compiled-byte comparison, or gate
claim. The meaning of mode 2 and the DEX word remains open. Next trace
the writer of +0x50 to identify its source.
