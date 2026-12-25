# RE-001 #3906 Foundation slow mutex fallback

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base cac6eb0202636fd8758eaed6fffcd1a8c6dbe88d ended at the shard SlowLock
callback. src/node115-billion-remainder/lib.rs now projects the timed path
as timed_lock with external clock and lock events.

## Evidence

offline.log records FDE headers, digests and original ELF VA instructions.
The shard call at 0x63b94b3 passes shard+0x40. Within the 366-byte FDE
[0x63bf680,0x63bf7ee), CPU word 1 at 0x6511730 leads to 0x63bf720.
The first clock sample precedes locked xadd at +36. A successful retry
decrements that field and increments +24 alone. Blocking sets +104 before
decrementing +36. Peak +32 uses the saved pre-block incremented count
even if other waiters arrived. Names infer roles from these operations.

The initial RELATIVE at 0x64df1e8 selects 0x63bfa70. Both it and
0x63bfcf0 call clock_gettime(6). The update clamps a wrapped nanosecond
word to the original unsigned lower bound. Copy, subtract, add and compare
at 0x63bfbf0/0x63bfc40/0x63bfc20/0x63bfc00 yield total +0, longest +8
and count +16. The replay follows those instructions through return.

## Reproduce

From root with Python 3.12, pyelftools 0.32, Capstone 5.0.7 and Rust 1.95.0
on Linux x86-64. Only independent Rust runs, using locked offline Cargo
and edition 2021 rustc -O. tests.log removes checkout prefixes.

```sh
export PYTHONPATH=work/i39libs
p=research/work-items/RE-001-node115-part-foundation-30-proof
bash "$p/interval-pair/check.sh" timed-lock
for i in interval-scan deferred-visit shard-visit; do
  python3 -B "$p/$i/replay.py" | diff "$p/$i/offline.log" -
done
(cd "$p/timed-lock" && sha256sum -c MANIFEST.sha256)
```

## Implementation and comparison

648/648 Rust traces agree including retry status truncation, changed waiter
counts, wrap, backward and equal times. Five instruction mutations diverged
with witnesses in offline.log. Normal return, successful samples, intact
canary and initial callback assumed. The projection tracks only live operands
and flags. No scheduler, spin loop, dynamic callback replacement or error
recovery. No compiled Rust equivalence, masks, two-build or complete
relocation claim. Existing dependency window node115-native-w2-1538
covers the parent. No new registration or gate. Next resolve spin budget
and busy-byte suppression before this fallback.
