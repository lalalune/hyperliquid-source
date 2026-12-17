# RE-008 #3928 • Checked exits after a mixed reward batch

Staking, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline 9d3d8090c07c4a2f917f0c0b1bd55335d88df662, refreshed to
26df29f709e037c791b8b57618ef13ecd6f0fbb1 with unchanged staking sources.

## Evidence

Change types: non-ui

Proof of change: The new case in src/node115-staking/tests/reward_delegation.rs
checks two rewards for the same user and flag. With one nanosecond left
on a 10-unit delegation, even withdrawing only its 2-unit reward fails
without mutation. A new 3-unit delegation from the same batch can exit
immediately. At the original deadline all 12 units can exit. The existing
Rust implements this sequence already.

[Static observations](static.log) use selected ELF virtual addresses and bytes
within FDE ranges. See the [reward row mapping](../../RE-008-node115-staking-crate-map/reward-delegation/README.md)
and [delegation record](../README.md) for field attribution.

* At 0x3c3816c the sum goes to the aggregate, while 0x3c381b6 passes
  the individual amount in rdx to stack +0x70. The call at 0x3c381ef
  uses mode 2 and byte 1 through the relocation at 0x64e7e70.
  Input +8 goes through stack +0x40 at 0x3c35028, then bit zero
  reaches +0x11c relative to the stack at 0x3c35936. The argument
  block starts at +0x90, so the callee reads +0x8c at 0x4221fc1.
* The occupied path adds to the single amount, then reads 12 bytes
  from the entry at +8 and +16 (0x42220da) and writes them back
  (0x422246b). The vacant path at 0x4222101 takes those bytes from
  the input time at block +0x58 and stages them beside the amount
  at 0x4222247. This explains why the aggregate shares no deadline.
* For the initial ordinary stake, chain index 2 selects 120.0 seconds
  at 0x4578b0. Raw exit 1 for a different address takes mode zero
  at 0x2c68c34. The amount check at 0x42217ac precedes the time
  comparison. With day and second equal, 0x42218df admits equality
  and rejects a later lock with 0x10e before the credit at 0x422180a.

Test results: [Before](before.log) 2/2 and [after](after.log) 3/3 focused
tests passed. The clean staking suite passed 132/132 on stable 1.97.1.

Runtime logs: [Isolated mutations](negative.log) replace the old deadline
with payment time or add a lock to a new reward. Both fail the new test.
The first passes both earlier reward tests. An initial full run sharing
the mutants' build directory [failed](shared-build.log) with the second
mutation's extra day on new_no_lockup. Using separate target directories
resolved it without a source change. Logs retain test output excerpts
and redact the checkout prefix.

## Reproduce

Run from the repository root after make index fde-index. Run the focused
command before and after applying the test. Use separate build directories
for the unmodified library and controls.

```bash
cargo +stable test --locked --offline --manifest-path src/node115-staking/Cargo.toml --target-dir work/reward-lock/clean --test reward_delegation -- --test-threads=1
cargo +stable test --locked --offline --manifest-path src/node115-staking/Cargo.toml --target-dir work/reward-lock/clean
set -eo pipefail
B=artifacts/node/115/hl-node
sha256sum "$B"
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $B" | sha256sum -c -
cargo +stable --version
rustc +stable -vV
objdump --version | head -1
readelf -SW "$B" | grep ' .text '
readelf -rW "$B" | grep '^0*64e7e70 '
objdump -s --start-address=0x4578a0 --stop-address=0x4578c0 "$B"
while read -r a b rest; do
  echo "$a $b"
  objdump -dw -Mintel --start-address="$a" --stop-address="$b" "$B" |
  sed -nE '/^ (2c68(bf.|c[0123].|c4e|cdc)|3c3(81[6789a-f].|502[8c]|516.|517c|5189|5330|5897|58fd|590.|591.|592f|593.|594.|5950)|422(1f(51|9a|c1|c8|fe)|200.|207.|2081|20[b-f].|21[01].|224.|225.|22aa|230.|246.|247[37b]|18[b-f].|1906|17[abf].|180[14a])):/ {s/ <.*//;s/[[:space:]]+$//;p;}'
done < <(grep -E '^0x(2c68bb0|3c34fd0|3c37ae0|4221510|4221f40)\s' work/index/node-115-fde.tsv)
set -eo pipefail
C=src/node115-staking
M=work/reward-lock/mutant
mkdir -p "$M/src" "$M/tests"
cp "$C/Cargo.lock" "$M"
sed 's|path = "../node115-|path = "../../../src/node115-|g' "$C/Cargo.toml" > "$M/Cargo.toml"
cp -r "$C/src/." "$M/src"
cp "$C/tests/reward_delegation.rs" "$M/tests"
for edit in 's/if !no_lockup {/if no_lockup { entry.locked_until = now; } else {/' 's/let locked_until = if no_lockup {/let locked_until = if false {/'; do
  echo "$edit"
  sed "$edit" "$C/src/delegation.rs" > "$M/src/delegation.rs"
  status=0
  cargo +stable test --locked --offline --manifest-path "$M/Cargo.toml" --target-dir work/reward-lock/control --test reward_delegation -- --test-threads=1 || status=$?
  echo "exit $status"
  test "$status" = 101
done
```

The fixture supplies a liquid balance and one resolved epoch. The timestamps
are synthetic inputs to separate calls. Whether live scheduling permits
these calls at the same timestamp remains open. Next trace that ordering
at the caller. No captured execution, compiled comparison or gate claim.
