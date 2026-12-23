# RE-010 #3924 checked grouped claim delivery

Action-dispatch, Linux x86-64 #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base d4b237ef5eb71c9cd7a36b356e9a0f19b60e5d79 handled time arithmetic
but required an external delay callback. Independent MIT EventSink::send_timed
in src/node115-claim-rewards/sink.rs now applies the fixed checked adjustment
on the grouped path. The earlier injectable send is retained for replay.

## Reproduce

Linux x86-64 root, Python 3.12.3, Capstone 5.0.7, GNU binutils 2.42,
rustc 1.95.0. Only reconstructed code runs. tests.log strips root paths
and trailing whitespace. probe.rs includes the crate's sink test fixture.

```sh
set -eo pipefail
p=research/work-items/RE-010-node115-claim-rewards-source
s=src/node115-claim-rewards
for mode in '' --release; do cargo test --offline --locked --manifest-path $s/Cargo.toml $mode; done
python3 -B $p/verify.py | diff $p/verification.json -
for x in account-credit event-quantity event-label event-record event-delivery immediate-writer ledger-json ledger-time ledger-date group-clock group-delay; do
  python3 -B $p/$x/replay.py | diff $p/$x/static.log -
done
sha256sum -c $p/MANIFEST.sha256
```

## Evidence

ELF VAs. static.log captures the grouped branch of the recorder FDE
[0x51ca4e0,0x51ca7c4), selected conversion path and full date helper.
After 0x51ca59d samples the clock again, a clear flag skips adjustment.
Otherwise 0x51ca5be loads 0.1 from 0x4593e0. At 0x15eda39 the exponent
selects the subsecond path. The restored mantissa shifted by 40 and
multiplied by a billion has high 32 bits of the 128-bit product
100000000 and discarded part below half. This fits the caller's signed
clamp and gives zero whole seconds at 0x51ca60a. See group-clock for
the full 0x162a9a0 comparison. Returned day seconds can only be 0 or
86400, passing both unsigned range checks at 0x51ca648 and 0x51ca668.
The quotient at 0x51ca693 therefore selects the current or next date.

0x16290d0 checks ordinal against 366 minus bit 3. The fast path keeps
the existing flags. At year end, prior leap counts at 0x46bcaa make
the next day exactly the next year's start modulo 146097. 0x1629259
rejects year 262143. Otherwise 0x1629269 loads the flags table at
0x46be3b. Rust calculates the cycle arithmetically. Zero date selects
the 12 bytes at 0x4679d0. The group passed at 0x51ca755 has block
number at +248, adjusted time at +256 and original block time at +268.

## Results and limits

21 tests per profile. Two independent optimized overflow-checked builds
each agree with 524286 target-table year ends and 2920 ordinary and
leap-second boundary probes. The maximum case uses the actual fallback
bytes. Omitting delay and flipping a year flag both break equality.
The oracle specializes observed branches to valid packed UTC samples.
No arbitrary duration, malformed date, OS clock, writer IO, unwind,
new compiled window or complete gate claim. Next trace 0x4e3be20's
group writer selection and failure path for claim events.
