# RE-010 #3924 claimRewards event time display

Action-dispatch, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 27c589cc22860a8e6a15275e31cbf984aa27f07b delegated both calendar
words to the caller. Independent MIT src/node115-claim-rewards/time.rs
now provides the clock portion. Date and wiring remain open here.

## Reproduce

Root, offline, Python 3.12.3, Capstone 5.0.7, binutils 2.42 and rustc
1.95.0. Only reconstructed code executes. tests.log removes root paths
and trailing whitespace. The replay compiles the source standalone twice
with a printing driver and ThinLTO. No imported crate or target execution.

```sh
set -eo pipefail
p=research/work-items/RE-010-node115-claim-rewards-source
d=src/node115-claim-rewards
for mode in '' --release; do cargo test --offline --locked --manifest-path $d/Cargo.toml $mode; done
python3 -B $p/verify.py | diff $p/verification.json -
for x in account-credit event-quantity event-label event-record event-delivery immediate-writer ledger-json ledger-time; do
  python3 -B $p/$x/replay.py | diff $p/$x/static.log -
done
sha256sum -c $p/MANIFEST.sha256
```

## Evidence and results

ELF VAs. After date and T succeed, 0x57a6f4a advances four bytes
(event +236), then 0x57a6f5b jumps via 0x64e1160 to the entire FDE
[0x162a760,0x162a996). Seconds and nanos are consecutive u32s.
0x162a789 increments the displayed second for nanos >= 1e9 and subtracts
one billion once. No carry into minutes. 0x162a8d5 skips zero fractions,
then two multiply/rotate tests choose millisecond or microsecond precision
before the nine-place fallback. static.log retains instructions, bytes,
relative slots, compiled symbols' addresses and both raw builds.

Both builds match 538/566 raw and 538/538 outside seven RIP disp32s
listed in static.log. Three descriptors match 30/30 unmasked.
The u32 display and fmt::write slots map to 0x1688a20 and 0x1680500.
No independent callee body, dynamic writer vtable or whole ELF claim.
Flipping the first code byte or each descriptor head fails comparison.
17 tests per Cargo profile including short writes. Each driver matches
691200/691200 rows against the target arithmetic model across every
second of a day and eight nanos inputs including synthetic leap cases.
Suppressing the leap increment breaks 259200. No claim on which synthetic
states can originate on chain. Existing node115-thinlto-162a760 covers
this window. No registration or gate. Next recover date via 0x64e1158.
