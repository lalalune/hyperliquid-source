# RE-008 #3928 — Moving stake between validators after profile changes

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial base e1f94a8595da64f6a3bf0825cae0a3803d403eec, refreshed to
d0bbc0289fe4dbe3cc38b5582dc457c49d9ef3f6 with unchanged staking sources.

## Evidence

Change types: non-ui

Proof of change: Added a two-validator case in src/node115-staking/tests/live_membership.rs.
Existing Rust already handles the sequence. Addresses differ only in byte 20.
The source closes to deposits after the user stakes 10 there and 2 elsewhere.
A checked exit of 6 fails one nanosecond early and succeeds at equality.
The destination then closes and refuses the deposit without consuming the
credit. Reopening only that destination permits the retry. The user holds
4 and 8 with locks at seconds 220 and 340. Both refusals preserve the entire
delegation state.

Static observations in [static.log](static.log) use ELF VAs and selected
instructions within unwind ranges. 0x2c68c17 and 0x3c35385 include the address
tail before the self branches. Raw 1 for a different owner yields mode 0,
bypassing profile admission at 0x3c3516c. The lock comparison at 0x42218df
admits equality. 0x42217f4 through 0x422180a credit the difference to the
balance reached via +0x228. Raw 0 yields mode 2. The [live profile writer](../../RE-008-node115-staking-crate-map/live-profile-eligibility/README.md)
at 0x3cddaef covers +0x50. A one at 0x3c35487 reaches 0x10c before the
0x4222002 debit. Active stake changes via 0x42258d0 and 0x4225a30.
At [history](../../RE-008-node115-staking-crate-map/delegation-history/README.md)
key 1801 after key 1, the new source minimum is the remainder 4
(0x42219c8), while the destination retains its prior 2 (0x422257a).

Test results: [before.log](before.log) has four passes and [after.log](after.log)
has five. All 127 staking tests passed on stable 1.97.1. The parent records
differ only in Capstone version (4.0.2 here versus 5.0.7). All 16 fresh
facts and six corruption controls passed. No parent records rewritten.

Runtime logs: [negative.log](negative.log) shows failures on two independent
Rust mutations in ignored copies, truncating the post-exit comparison and
ignoring profile admission. Reproduce at repository root after make index
fde-index. Run the focused command on the base and again with the new test.

```bash
cargo +stable test --offline --locked --manifest-path src/node115-staking/Cargo.toml --target-dir work/move/build --test live_membership -- --test-threads=1
cargo +stable test --offline --locked --manifest-path src/node115-staking/Cargo.toml --target-dir work/move/build
set -eo pipefail
B=artifacts/node/115/hl-node
sha256sum "$B"
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $B" | sha256sum -c -
cargo +stable --version
rustc +stable --version
objdump --version | head -1
readelf -SW "$B" | grep ' .text '
readelf -rW "$B" | grep '^0*64e7e70 '
python3 -B - <<'PY'
from tests.test_node115_staking_delegation import load_verify_module
import json
m=load_verify_module()
r=m.build_records(m.ElfImage(m.TARGET_BIN))
old=json.loads(m.RECORDS_PATH.read_text())
print("record differences", [(k,old[k],r[k]) for k in old if old[k]!=r[k]])
assert old.keys()==r.keys() and all(old[k]==r[k] for k in old if k!='capstone_version')
print(m.check_facts(r),m.run_negative_controls(r))
PY
while read -r start end rest; do
  echo "$start $end"
  objdump -dw -Mintel --start-address="$start" --stop-address="$end" "$B" |
  sed -nE '/^ (2c68(bf.|c[0123].|c4e|cdc)|3c35(16.|189|18f|28e|330|372|37.|38.|39.|3a5|487|48c|5cb|5d.|614|950|988)|3c3e9bc|3cddaef|422(17d.|17f.|180[14a]|18d.|1906|199[9d]|19a2|19c[38]|1fe8|200[25c]|257.|258[1a]|59f6|5a1[06a]|5b5[06])):/ {s/ <.*//;s/[[:space:]]+$//;p;}'
done < <(grep -E '^0x(2c68bb0|3c34fd0|3c3d480|3cdd700|4221510|4221f40|42258d0|4225a30)\s' work/index/node-115-fde.tsv)
set -eo pipefail
C=src/node115-staking
M=work/move/mutant
mkdir -p "$M/src" "$M/tests"
cp "$C"/Cargo.lock "$M"
sed 's|path = "../node115-|path = "../../../src/node115-|g' "$C/Cargo.toml" > "$M/Cargo.toml"
cp -r "$C"/src/. "$M/src"
cp "$C/tests/live_membership.rs" "$M/tests"
for edit in 's/if user != validator {/if user[..16] != validator[..16] {/' 's/(!no_lockup && info.profile_disabled) || //'; do
  echo "$edit"
  sed "$edit" "$C/src/delegation.rs" > "$M/src/delegation.rs"
  status=0
  cargo +stable test --offline --locked --manifest-path "$M/Cargo.toml" --target-dir work/move/control --test live_membership moving_stake || status=$?
  test "$status" = 101
done
```

Synthetic ordinary balances, separate actions and a fixed history clock
during the move. Outer rollback and validator removal between actions
remain unverified. Next trace deletion of a destination with zero stake.
No target execution, byte identity or gate claim.
