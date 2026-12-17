# RE-010 #3925 — withdrawal lock after a vault top-up

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base e77ded0048112f0b0fcf40df1ca387a6e9abcd75. Independent Rust, MIT.
Initial focused runs used 3c6247f897a87e8b44e247e16845c11f529dedf7,
with unchanged src/vaults through the refresh.

## Evidence

Change types: non-ui
Test results: Cargo and rustc 1.97.1, 2/2 focused tests and 52/52 vault tests in each of debug and release.
Proof of change: before.log records the missing conversion (E0599). With the conversion, the gate rejects one nanosecond before expiry and admits at equality. Substituting +0x18 for +0x24 fails both tests.
Runtime logs: offline before.log, wrong-field.log, after.log, debug.log and release.log. target.log contains selected ELF VA instructions, slots, constants and hashes.

## Observations

Arm 44 passes the stack clock at +0x1c0 in r8 at 0x2c4000a
and in r9 at 0x2c407a8 for the respective calls. The RELATIVE
slots resolve to 0x44ae810 and 0x44ab4a0. The move saves r8 at
0x44ae8b6 and overwrites the selected row's +0x2c and +0x24
at 0x44aefbc and 0x44aefc2. See vaults-move-core-115 for the
preceding balance rejection and settlement call. Both map paths at
0x44ab8b2 and 0x44ab8c8 skip the check for low dword 1. Otherwise
0x44ab8d3 reloads those same twelve bytes and uses vault +0x78.
0x454110 supplies 20 and 86400 seconds for the creation defaults.

The duration stub in vaults-withdraw-gate-115 assumed a panic for
exceptional inputs. Slot 0x64e0f70 resolves to 0x15ed960.
Negative values and exponents at least 0x43f take the scaled
microsecond path via 0x15ed96e, with nonfinite products mapped to
zero and unsigned clamping. This difference matters for malformed
duration controls. Normal fractional ties use parity at 0x15edacd.
0x44ab905 caps nanoseconds at signed MAX (106751 days and
85636.854775807 seconds). 0x162a9c9 handles leap fractions,
0x162aa6b splits days and 0x16290d5 extracts the ordinal.
A zero date result selects 0x4679d0. Signed date then unsigned
seconds and nanos comparisons lead to 0x0c only for earlier times.

## Interpretation and limits

WithdrawDepositor::from_deposit projects the current weight and
last successful deposit time into the existing gate. A top-up
relocks even a withdrawal smaller than the original position.
Days use the action-dispatch CE convention for valid packed dates.
The packed epoch at 0x44aceec anchors the synthetic fixtures.
The tests supply equity, settlement weights and available funds.
Exceptional durations and leap seconds are arithmetic probes with
unproven reachability. Malformed clocks, dispatch integration and
compiled identity remain open. No masks, gate changes or captured
execution. Next compare the dispatch adapter's integer lock duration
against persisted fractional values.

## Reproduce

Run from the repository root with the #115 FDE index present.
Checkout paths in Cargo logs become <repo>. Suite logs retain
the harness names and result lines. Strip trailing whitespace.

```bash
b=artifacts/node/115/hl-node
sha256sum "$b" src/vaults/{Cargo.lock,src/withdraw.rs,tests/deposit_lock_115.rs}
cargo +stable -V; rustc +stable -V; objdump -v |head -1
grep -E '^0x(44ae810|44ab4a0|44acdc0|15ed960|16290d0|162a9a0)\b' work/index/node-115-fde.tsv
readelf -Wr "$b" |grep -E '00000000064e(0aa0|0f70|0f78|1890|7bb0|7bc0) '
for range in 454110:454120 4679d0:4679dc 4599a0:4599a8 459090:459098; do
  objdump -s --start-address=0x${range%:*} --stop-address=0x${range#*:} "$b" |grep '^ '
done
for range in 2c3f5e0:2c407c5 44ae320:44ae805 44ae810:44af2e1 44ab4a0:44abfaf 44acdc0:44ad02c 15ed960:15edb81 16290d0:16292fc 162a9a0:162ab02; do
  objdump -d -w -Mintel --start-address=0x${range%:*} --stop-address=0x${range#*:} "$b"
done |grep -E '^ (2c(3ff58|3ff68|4000a|40012|4001f|40022|407a8|407b0|407bf)|44ae(4aa|4ad|4b1|4b8|8b6|fb[049c-f]|fc2)|44ab(8[b-d].|8e[39]|90[15f]|91[269d]|944|9ad|9b[35]|9d6|9[f].|a[01].)|44aceec|15ed(96.|97[7d]|99.|9a.|9[b-c].|a[45].|ac.|ad.|b[45].|b6e|b74)|162(90d[58]|9106|925f|a9[c-e].|aa[01236].)):'
args=(--locked --offline --manifest-path src/vaults/Cargo.toml --target-dir work/vault-3925)
cargo +stable test "${args[@]}" --test deposit_lock_115
cargo +stable test "${args[@]}"
cargo +stable test "${args[@]}" --release
# Negative controls in a fresh ignored directory
mkdir -p work/lock-control
cp -r src/vaults work/lock-control/
for d in src/node115-{vault-*,event-context-id}; do ln -s "$PWD/$d" work/lock-control/; done
ctrl=work/lock-control/vaults
control=(--locked --offline --manifest-path "$ctrl/Cargo.toml" --target-dir work/lock-control/target --test deposit_lock_115)
git show 3c6247f897a87e8b44e247e16845c11f529dedf7:src/vaults/src/withdraw.rs > "$ctrl/src/withdraw.rs"
cargo +stable test "${control[@]}" # expected exit 101
sed 's/let stamp = entry.timestamp_aux;/let stamp = entry.mid;/' src/vaults/src/withdraw.rs > "$ctrl/src/withdraw.rs"
cargo +stable test "${control[@]}" # expected exit 101
```
