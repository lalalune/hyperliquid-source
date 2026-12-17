# RE-008 #3928 — Which withdrawal deadlines share a maturity bucket?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference checkout `e934c4c3f5f7d7558628b6d3f22388cac305b668`.
Refresh to `581e60a714633bdefc35dffa652906914e5b0f1c` left the staking
crate and parent packet unchanged. Only static ELF virtual addresses are used.

## Observations

[Selected instructions and data](trace.log) follow the [batch 10](../../RE-008-node115-staking-identity-batch-10/README.md)
enqueue and account lock paths. Both decrement the chain byte and use
unsigned below two to select the second double. At 0x450d00 the pair is
604800 and 300 seconds. At 0x454770 it is 31557600 and 300 seconds.
The two sites inline the deadline calculation. Both use the same three
relative slots for duration conversion, time addition and date addition
as the [deadline packet](../../RE-008-node115-cooldown-deadline-execution/README.md)
at revision `429d9d6e3d2e3607b6197bc35daf386fabe9b391`.

* For these positive whole seconds, 0x162a9c9 tests the fraction against
  one billion. At or above it, 0x162a9d4 takes the positive-duration
  branch to 0x162aa0c, subtracting one billion before adding seconds.
* Date addition has a year range check at 0x1629259. A zero return takes
  0x36cb989 or 0x3c3f52e to the fallback at 0x4679d0. The packed date
  0x7fffd6de has year 262142 and ordinal 365, day 95745399 from CE.
  The next two words are 86399 and 999999999. Enqueue passes the selected
  12 bytes to 0x3ccfa20. Lock stores them at account offsets 8 and 16.
* With equal date and seconds, 0x3c3bd70 rejects earlier nanos and clears
  the lock at equality. The [queue split](../completion-order/README.md)
  counts strictly earlier keys at 0x3d5c670.

## Rust interpretation and controls

In `src/node115-staking/src/withdrawal_queue.rs`, both sites now use
`JailingTime::cooldown_deadline`. The old whole-second addition preserved
an extended fraction and allowed dates past the native maximum.
[Before](before.log) all three new tests failed (101). [After](after.log)
all three passed (0). An ordinary request and a leap-second request
with the same fractional part now pay together in insertion order one
nanosecond after maturity on all four chains. The last-day control pays
the earlier row and leaves the clamped row pending at equality. The
lock test distinguishes rejection one nanosecond early from acceptance
at expiry.

## Reproduction

From repository root after `make index fde-index`, GNU binutils 2.42.
FDEs bound decoding only. The selection omits symbol annotations and
trailing whitespace. No operands are masked.

```bash
set -eo pipefail
b=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
readelf -rW "$b" | grep -E '^0*(64e0f70|64e0f78|64e0aa0) '
for a in 450d00 454770 4679d0; do
  objdump -s --start-address=0x$a --stop-address=$((0x$a+16)) "$b" | tail -1
done
for a in 3c3bbd0 36cb770 3c3f420 162a9a0 16290d0 3d5c5d0; do
  end=$(awk -v va=0x$a '$1==va {print $2}' work/index/node-115-fde.tsv)
  objdump -d -Mintel -w --start-address=0x$a --stop-address="$end" "$b"
done | grep -E '^ *(3c3b(d6d|d70|d76|ea6|f30)|36cb(893|898|89c|89f|8a6|8b9|8c1|8c6|8d5|916|93b|957|981|987|989|994|9a3|9aa|9b3|9c0|9cb|9f9)|3c3f(43a|43e|441|444|44b|45e|4bb|4e0|4fc|526|52c|52e|539|548|54f|556|584|58b)|162a(9a4|9c9|9cf|9d1|9d4|a0c|a12|a1b|a25|a2b)|1629(15b|24f|256|259|25f|265|274|279)|3d5c(66a|66d|670|676)):' | sed 's/ <.*//;s/[[:space:]]*$//'
```

For baseline, copy only `src/node115-staking/tests/withdrawal_deadline_115.rs`
into the initial checkout. Run the same command before and after, retaining
output from `running 3 tests` onward. Stable debug defaults, existing lockfile.

```bash
export CARGO_TARGET_DIR=$PWD/work/withdrawal3928/target
cargo +stable test --offline --locked --manifest-path src/node115-staking/Cargo.toml --test withdrawal_deadline_115 -- --test-threads=1
```

[Checks](checks.log) include the Python 3.12.3 parent test failure.
The only differing field was Capstone 4.0.2 here versus 5.0.7 recorded.
The separate comparison checks every other field and runs the six facts
and six corruption controls on live static records. No parent edits.

```bash
set -eo pipefail
p=research/work-items/RE-008-node115-staking-withdrawal-queue
python3 -B -m unittest tests.test_node115_staking_withdrawal_queue 2>&1 | tail -6 || echo "unittest exit $?"
python3 -B - "$p" <<'PY'
import json, sys
sys.path.insert(0, sys.argv[1])
import verify as v
old = json.loads(v.RECORDS_PATH.read_text())
new = v.build_records(v.ElfImage(v.TARGET_BIN))
print("stored/live Capstone", old["capstone_version"], new["capstone_version"])
assert old | {"capstone_version": new["capstone_version"]} == new
print("all other fields equal", len(v.check_facts(new)), "facts", len(v.run_negative_controls(new)), "controls")
PY
cargo +stable --version
rustc +stable --version
cargo +stable test --offline --locked --manifest-path src/node115-staking/Cargo.toml 2>&1 |
  awk '/^test result:/{n+=$4; f+=$6; i+=$8} END{print n,"passed",f,"failed",i,"ignored"}'
```

The inputs are synthetic chrono boundaries. Whether the block timestamp
source can supply extended fractions remains open. No captured execution,
new byte comparison, spot credit proof or gate change. Next trace the
timestamp conversion feeding 0x3c3bbd0.
