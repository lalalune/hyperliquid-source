# RE-010 · Does a zero share or remainder end fee routing?

#3924 action-dispatch, Linux x86-64 #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `79a6501406449b031802dce510ed07f4c5cbb501`. Static regression only
in `src/action-dispatch/src/vault.rs`. Existing single-rate fixtures cannot
distinguish the original fee from a declining multiplier on later routes.

## Observations

The creation and netting calls at ELF VAs 0x2c3e06e and 0x4486584 use
the same relative relocation to 0x4479590. On its route path 0x4479735
converts signed R15 once and saves the double at rsp+0x88. Each 0x44797dc
multiply uses that slot. For the small finite products below, 0x447981f
truncates toward zero. At 0x4479835 the signed subtraction updates the
remainder on the non-overflow path. The call at 0x4479846 takes the share
in RDX even for zero. The loop branches by iterator state and exhaustion,
without testing the remainder. At 0x44798d3 the same helper receives R15.
It saves RDX at 0x4477941 and adds it to the selected row at +0x48.

## Inference and controls

For 11 the exact binary products are 0.6875, 5.5, 6.875 and 2.75.
Truncation gives 0, 5, 6 and 2. The third share exhausts the fee, yet
the fourth leaves -2 for the final call. Negating the fee reverses every
sign. For zero the four share calls and final call still occur. The test uses distinct
ledger entries as witnesses for calls, including zero deltas.

`offline.log` retains raw test sections and suite summaries. Run the listed
commands from the repo root with `export CARGO_TARGET_DIR="$PWD/work/worker4/target"`.
Before adding the test the filter selected zero tests. With the test, repeat
the filter with each temporary change to pay_fee separately and restore
the source between runs. All five controls failed as expected.

- stop — break at loop entry if remaining equals zero.
- nearest — apply .round() to the product before finite_clamp_i64.
- floor — apply .floor() to the product. This fails on -11.
- running — multiply the rate by remaining instead of fee.
- zero — guard the final change call with remaining != 0.

Restored source passed 1 focused test, 24 library tests and 25 vault
integration tests. No production change or gate claim.

## Static replay

`target.log` retains instruction bytes with symbol annotations omitted.
FDE ranges are unwind extents. From the repository root after make fde-index
use GNU Binutils 2.42 and the following commands.

```sh
elf=artifacts/node/115/hl-node
sha256sum "$elf"
grep -E '^0x447(9590|7930)' work/index/node-115-fde.tsv
readelf -Wr "$elf" | grep '00000000064e7918 '
for r in 2c3e050:2c3e074 4486573:448658a 4479732:44798d8 4477941:447794c 44779e7:44779f6 4477b28:4477b49; do
  objdump -d -Mintel -w --start-address=0x${r%:*} --stop-address=0x${r#*:} "$elf"
done
```

The synthetic rates sum above one to expose early exit. Whether upstream
configuration admits such a sum remains open. Next trace its validation.
Native index maintenance, overflow diagnostics and compiled identity remain
unverified. No captured code ran.
