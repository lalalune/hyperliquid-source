# RE-001 #3906 Foundation shard continuation during interval scans

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 1dbab69412afe60990cb5a32dd7c653175d39a3b stopped at the Shard event.
src/node115-billion-remainder/lib.rs adds visit_shard for that callback.

## Evidence

offline.log includes raw ELF VA disassembly and FDE headers relative to
CIE 0xca6ed8. Both scan visits end at 0x6361277 with RSI = arena+0x2998.
In [0x63c0430,0x63c044c) byte +0x10 gates a tail jump with RSI advanced
by 0xf3b0. The same enable offset guards the second interval callback
in interval-pair. Its value can be read afresh between the two operations.

Inside [0x63b9440,0x63b94c1) the trylock uses shard+0x80. Failure
calls 0x63bf680 with +0x40 and sets +0xa8 to one after return.
Both paths reach 0x63b946b. Acquisition count +0x78 always advances.
A changed context at +0x70 also increments +0x68. The call at 0x63b948a
passes context, shard and one to 0x63b7900 before clearing +0xa8 and
tail unlocking +0x80. Names follow RE-002-node115-jemalloc-source-link.
Actual PLT relocations and argument checks are in the replay.

## Reproduce

Run from repository root on Linux x86-64 with Python 3.12.3, Capstone
5.0.7, pyelftools 0.32 and rustc 1.95.0. Only reconstructed Rust runs.
The sibling check uses locked offline Cargo and edition 2021 rustc -O.
tests.log records the source digest with checkout prefixes removed.

```sh
export PYTHONPATH=work/i39libs
p=research/work-items/RE-001-node115-part-foundation-30-proof
bash "$p/interval-pair/check.sh" shard-visit
for i in interval-scan deferred-visit; do
  python3 -B "$p/$i/replay.py" | diff "$p/$i/offline.log" -
done
(cd "$p/shard-visit" && sha256sum -c MANIFEST.sha256)
```

## Implementation and comparison

The sibling static operand projection starts here at the enable check.
144/144 Rust traces matched for three enable bytes, three statuses,
same or different context, zero or maximum counters, two initial busy
bytes and unchanged or replaced slow-path counters. Injecting (11,42,17)
on slow return tests load order only. Actual slow lock effects remain
unknown. Three branch inversions and one busy-store mutation diverged.
Eleven Rust tests, ten Python tests and six previous replays passed.

Ordinary returns assumed. No contention scheduling, native locking,
compiled equivalence, normalization, two-build or full data and relocation
closure claimed. Both bodies already have dependency comparisons.
No registration or acceptance change requested. Next resolve the
counter updates inside the slow helper at 0x63bf680.
