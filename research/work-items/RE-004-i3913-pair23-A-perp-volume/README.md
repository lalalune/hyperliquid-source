# RE-004 #3913 — Failure order and volume carries in a perpetual fill

- Component `fees`, Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source baseline `979e2fa219541d989738686f494d3d5c00d0d557`. [Input hashes](inputs.sha256)
  identify the interpreter, fixture, lock and changed Rust files as tested.
  Follow-up baseline `235301406f18926c24928a38a6b54c74c360257e`,
  with unchanged fee sources at `e6b04c0624a464a157480899c1705ceb3c8857b5`.
- Question — What remains written when the fee scaler fails, and how does the
  writer order its six volume updates and their overflow reports?
- Scope — One selected side in an occupied DEX user entry, a present date in
  wrapped deques, the main DEX or the fixed HIP-3 scale. Addresses are ELF VAs.
  The writer FDE covers `0x44896f0..0x448a362` (3,186 bytes). An unwind extent
  alone does not establish a source function boundary.

## Reproduce

Run from the repository root after applying the change. Python 3.12.14,
Capstone 5.0.7, Rust 1.95.0 (`59807616e`), Cargo 1.95.0 (`f2d3ce0bd`).
The host was macOS 26.6.2 on arm64. The scripts parse the authenticated
ELF and interpret instructions with `tools/x86_115.py`. They never launch
the node. No network, service, chain data or private keys are required.

```sh
packet=research/work-items/RE-004-i3913-pair23-A-perp-volume
python3 -B "$packet/verify.py" | diff -u "$packet/results.json" -
shasum -a 256 -c "$packet/inputs.sha256"
(cd "$packet" && shasum -a 256 -c MANIFEST.sha256)
export CARGO_BUILD_JOBS=1
cargo +1.95.0 test --offline --locked --manifest-path src/node115-fees/Cargo.toml \
  --test perp_volume_order --test perp_volume_writer --test perp_fill_trial_ledger_emulation \
  --test window_shapes_emulation --test scale_table_emulation --test base_fee_cap --test integration
cargo +1.95.0 check --offline --locked --target x86_64-unknown-linux-gnu \
  --manifest-path src/node115-fees/Cargo.toml --test perp_volume_order --test perp_volume_writer --test settle_fill_fee_atomicity
python3 -B -m unittest tests.test_fill_fee_scaling_115
cargo +1.95.0 test --offline --locked --manifest-path src/node115-fees/Cargo.toml --lib --tests
```

The recorded commands ran against an isolated copy of the fee crate with
unchanged path dependencies. [offline.log](offline.log) normalizes the
staging and build paths. The initial isolated setup lacked the source link
for `src/node115-u64-key-hash/lib.rs`. Restoring the existing path to the
stage allowed the unchanged baseline to build. No manifest changed.
For the baseline comparison, add only `tests/perp_volume_order.rs` to the
baseline fee crate and the [vectors](vectors.tsv) at this path, then run
the first Cargo command with only `--test perp_volume_order`.

## Evidence

The check binds three caller instructions at `0x2419ee5`, `0x593ae60` and
`0x593b9b0` to the `R_X86_64_RELATIVE` slot `0x64e5b40` for this writer.
The [interpreter](verify.py) extends the existing
[perp ledger fixture](../RE-004-i3913-perp-fill-trial-ledger/README.md).
The writer takes the DEX in RDI, fill in RSI, side index in EDX and fee
state in RCX. It executes the credit, checked scaler, distribution and
daily row accessors as interpreted target code. User maps are occupied
fixture entries. Allocation, libc transfers, report and panic slots retain
the fixture's hooks. The checked scaler stops at its panic slot. There
is no native unwinding.

### Observed settlement order

After the tag 2 bypass, `e8 7a 08 79 ff` at `0x4489b71` calls the extra
credit helper `0x3c1a3f0`. The call `e8 09 cb 21 00` at `0x4489d52`
scales the record at `0x46a6860`. The distributor `0x3c1ae50` follows
at `0x4489d83`. The scaler checks unsigned multiplication by 100 on
gross, rebate, referral, builder total and trial in that order, at
`0x46a6876`, `0x46a6888`, `0x46a68ac`, `0x46a68e0` and
`0x46a6918` when both optional entries exist.

Each of the five failure cases puts `u64::MAX / 100 + 1` in the selected
field and every later field. The last multiply reached identifies the
first failing word. All five reach slot `0x64df830` at
`l1/src/fees/compute.rs:45:42` after saturating the extra credit to
`u64::MAX` and issuing one report. They never reach distribution or
the volume stage. The Rust error names in the vectors are a mapping of
the last multiply, not binary strings.

### Rechecking the atomicity assumption

Commit `68552e3272157b120675b554313801fa3a3c297b` moved the scaling
check ahead of credit and added `tests/settle_fill_fee_atomicity.rs`.
The earlier [fill scaling packet](../RE-004-node115-fill-fee-scaling/README.md)
records the reverse call order. To resolve the conflict, the interpreter
replays the two original ledger states with user `[0x11; 20]`, token 0,
gross `u64::MAX / 100 + 1` and an extra credit of 500. The main DEX
fixture uses notional 5,000,000 and factor 1.0. The occupied user row
has either no token cells or one cell with V = `u64::MAX`.

For tags 0 and 1, an empty ledger gains one cell with V = 500, other
words zero and no report. A seeded cell stays saturated and issues
one report with Location `0x6493948`. Both tags stop at `0x46a6973`
before other scaling checks, distribution and volume writes. Tag 2
skips the fee branch, leaving either ledger and its report log untouched
while adding 500 to the user's scaled volume. The six raw results are
in [atomicity_cases](results.json). The tag 1 record supplies a zero
referral amount and address. The old Rust input had no primary value.
The gross overflow precedes use of the optional field in either case.

The corrected test keeps the original tag 1 cases and checks tags 0
and 2 as controls, including the complete ledger and exact reports.
The old assertion's failure is retained in [offline.log](offline.log).
To reproduce it, use the patched crate with the original test from
`235301406f` and run `--test settle_fill_fee_atomicity`. The direct
callers in the unmodified Rust source were that test and
`tests/integration.rs`. The latter covers successful distribution and
the tag 2 bypass. Both `exchange/src/perp_distribution.rs` and
`node115-fees/src/fill_settlement.rs` already credit before scaling.
These checks describe local state on reaching a panic. No assumption
is made about a higher-level caller rolling back a block.

### Observed volume writes

All six carry handlers call slot `0x64e4ea8` (target `0x4524e40`) with
EDI zero and RSI `0x6493948` (`l1/src/qtys/impl_ntl.rs:682:1`). For every
call the interpreter snapshots the seven volume words. The earlier
writes are visible, the overflowing word still holds its original value
and subsequent words are untouched. The carry handler then stores
`u64::MAX`. An exact sum of `u64::MAX` generates no report.

| Order and destination | Carry branch | Report call | Increment |
| --- | --- | --- | --- |
| User +0x50 | `0x4489e99` | `0x448a200` | A |
| User +0x58 | `0x4489ead` | `0x448a222` | B |
| User date lane | `0x4489f03` | `0x448a24a` | A |
| User +0x60 | `0x4489f17` | `0x448a277` | C |
| DEX date lane 0 | `0x448a17e` | `0x448a29c` | A |
| DEX date lane 1 | `0x448a191` | `0x448a2c4` | B |

The user lane is 1 when the marker equals the side and 0 otherwise.
Only side 1 reaches the DEX rows. Tag 2 skips settlement and still
updates volume. The word at user +0x20 was tested with 0 and 7.
Both reads at `0x4489e86` and `0x4489f21` see the same value across
these operations. Neither user-set branch ran. This observation is
limited to these nonaliasing fixtures with returning reports.

A and B are interpreted as scaled and raw volume following the
[prior lane packet](../RE-004-node115-volume-maker-lane-115/README.md).
The business use of C remains unresolved. The fixed HIP-3 cases with
notional 123,456,789,000 and DEX factor 0.75 produce A = C = 925,925
and B = 9,259,259. `vectors.tsv` uses seven words in order of user
scaled, raw, maker, taker, C, DEX scaled and raw. The six cell words
are V, U, C, r, F and T of the earlier ledger packet. The claimed-reward
word in that cell is unrelated to the third volume counter.

## Implementation and comparison

The original `credit::settle_fill_fee` checked scaling first. All five
failure cases left extra credit at 18,446,744,073,708,625,691 and omitted
the report. Moving `extra_credit` ahead of scaling preserves the target
write on error. The separate `fill_settlement::settle_perp_fill` already
had this ordering.

The new `node115_fees::perp_fill::write_perp_side` joins the projected
fee ledger and volume writes for a resolved side, reusing the quote
record, daily window storage, lane selection and quantity saturation.
The caller supplies the amounts. The replay obtains them through
`compute_fill_fee_triple_from`. The test interrupts a recording sink
before each of six overflowing stores and checks the partial state.
This instrumentation tests store ordering independently of the final
saturated values.

## Results and limitations

- [103 cases](vectors.tsv) agree with Rust. They cover all 64 combinations
  of exact-limit and overflowing sums, 18 side/marker/tag combinations,
  five ordered scaler failures and 16 zero, rounding, cap and large-input
  cases. The Rust projection compares five represented fee-cell words,
  both recipient credits, the builder map, all volume words, error type
  and report count. It has no claimed-reward field.
- [Raw results](results.json) include 282 volume reports, six before-store
  snapshots for the all-carry case, 453/680 distinct writer instructions
  and 51/51 instructions in `0x448a1f7..0x448a2e0`. Each of 15 one-byte
  changes to interpreter input changes observed output or report trace.
  The original ELF is untouched. The five baseline failures and 25
  passing focused host tests are in [offline.log](offline.log). Linux
  x86-64 Cargo check passed. The follow-up adds six atomicity cases and
  three passing static tests. The full fee crate suite on the host passed
  176 tests across 48 targets, with 0 ignored.
  No Linux runtime, hosted CI or whole-repo test result is claimed.
- No compiled body or whole-ELF comparison was made. No operands were
  masked. No second build for binary identity, linker or runtime
  floating-point environment was measured. The ledger and daily windows
  are logical projections. Vacant user entries, physical allocation,
  full node integration, reboot, user-set transitions and complete call,
  table, diagnostic and unwind closure remain outside this result.
  No progress gate or new byte count is requested.

Next, compare the exchange caller's DEX aggregate and +0x60 persistence
across a day change and a restart, including scaled and raw values that
round differently near the cap.
