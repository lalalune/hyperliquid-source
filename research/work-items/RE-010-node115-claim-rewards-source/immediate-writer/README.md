# RE-010 #3924 claimRewards immediate writer

Action-dispatch, Linux x86-64 node #115, ELF virtual addresses.
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 96dee212537b30fc00e080d325eff81caa583b74 stopped at Delivery::Immediate.
Independent MIT src/node115-claim-rewards/writer.rs takes its time and event
through writer selection, line framing and post-write selection.

## Reproduce

Root, Python 3.12.3, Capstone 5.0.7, binutils 2.42 and rustc 1.95.0.
Offline only. tests.log removes checkout prefix.

```sh
set -eo pipefail
p=research/work-items/RE-010-node115-claim-rewards-source
c=src/node115-claim-rewards
python3 -B $p/verify.py | diff $p/verification.json -
for x in account-credit event-quantity event-label event-record event-delivery immediate-writer; do
  python3 -B $p/$x/replay.py | diff $p/$x/static.log -
done
for mode in '' --release; do cargo test --offline --locked --manifest-path $c/Cargo.toml $mode; done
sha256sum -c $p/MANIFEST.sha256
```

## Evidence

static.log records the call at 0x51ca578 and two complete FDEs.
At 0x4e3c5e0 selection via 0x64e0f80 precedes checking recorder+72.
Subtracting the disabled word from zero sets overflow. That branch
disposes of any owned candidate and returns. Otherwise a candidate
whose first word differs from 2^63 replaces the 80 bytes at +72
and fields +152, +168 and +169. Slot construction is abstracted into
selection. 0x4e3c6dc passes slot, sample and event to 0x50e24f0.
The 128-byte buffer goes to 0x51cb290. A nonzero result takes cleanup
without submission. Success grows on equality and appends LF before
0x14c37f0. Either normal return copies the original sample into +156.
Post-processing at 0x4e3c713 requires +170, the byte via 0x64e0f88
and a still-enabled slot. The names and backend types are inferred.

## Results and limitations

14 tests per profile. Two rustc builds match 640/640 branch traces each.
Allowing replacement to revive a disabled slot changes 240 traces.
Skipping timestamp and post on encoder error changes 80. Synthetic
callbacks include slot invalidation and boundary lengths 127/128/129.
No native execution, unwind, allocation failure, filesystem effects,
helper internals or ABI claims. The two foundation windows are already
registered. No new machine-code comparison, masks or gate requested.
Next resolve the LedgerUpdate delta in the event encoder.
