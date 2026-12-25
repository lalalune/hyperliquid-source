# RE-010 #3924 grouped claim clock arithmetic

Action-dispatch, Linux x86-64 #115, ELF VAs, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base b3b7dd01b83b259fceb8ea1e7144e1d9cae7a376 delegated the entire delay.
Independent MIT LedgerTime::shift in src/node115-claim-rewards/time.rs
now implements its signed time helper. The caller is still injectable.

## Reproduce

Root, Python 3.12.3, Capstone 5.0.7, GNU binutils 2.42, rustc 1.95.0.
Only independent code runs. tests.log strips root paths and trailing spaces.

```sh
set -eo pipefail
p=research/work-items/RE-010-node115-claim-rewards-source
s=src/node115-claim-rewards
for mode in '' --release; do cargo test --offline --locked --manifest-path $s/Cargo.toml $mode; done
python3 -B $p/verify.py | diff $p/verification.json -
for x in account-credit event-quantity event-label event-record event-delivery immediate-writer ledger-json ledger-time ledger-date group-clock; do
  python3 -B $p/$x/replay.py | diff $p/$x/static.log -
done
sha256sum -c $p/MANIFEST.sha256
```

## Evidence

0x51ca623 calls through 0x64e0f78 to FDE [0x162a9a0,0x162ab02).
RSI addresses the two time words. RDX and ECX carry floor seconds
and positive or zero nanos. 0x162a9a7 converts negative fractional
durations toward zero. Above or at a billion nanos, the early return
preserves a leap second until a positive fraction reaches two billion.
A negative whole second instead advances the base before subtraction.
The signed remainder correction at 0x162aa78 leaves seconds in the day
and the qword at output +8 holds the removed multiple of 86400.

## Comparison and limitations

static.log retains two rustc -O overflow-checked object builds.
306/354 raw, 306/306 outside six PC32 location and six GOTPCREL panic
fields. Applying S+A-P using the listed target placement gives 354/354.
Both overflow slots resolve to matching message prefixes. Locations
are assigned by observed site order, without claiming equal source
paths or panic coordinates. Moving a slot and changing the comparison
opcode both fail equality. 20 tests per profile cover signed borrow,
leap crossover and multiple days. Valid time and duration inputs only.
No unwind, complete linkage or whole ELF claim. Already registered
as node115-ovf-vendor-162a9a0. No new registration or gate.
Next connect the carry to checked date addition and the maximum fallback.
