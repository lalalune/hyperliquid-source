# RE-001 #3906 Foundation slow mutex spin decisions

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 2ad4c34ea5eb3990afbdd576fbf28a3dc9d1c94e modeled the timed fallback
alone. src/node115-billion-remainder/lib.rs adds spin_lock. On false
continue with timed_lock. On true the shard caller resumes at 0x63b94b8.

## Evidence

offline.log contains the FDE and ELF VA bytes of [0x63bf680,0x63bf7ee)
and its shard caller. The CPU comparison at 0x63bf6ac skips the loop
only for one. Pause precedes the +104 byte load. A nonzero byte and a
failed trylock both lead to 0x63bf6c0. The RIP-relative limit there
is reloaded on each failure. Its .data image at 0x64ffc98 is 600.
Roles follow RE-002-node115-jemalloc-source-link node115-native-w2-1538.
No assumption that this initial word survives configuration.

The signed greater-than and equality-to-minus-one results are saved
before incrementing the index. Thus even zero allows the first pause.
Success increments +24 and jumps into the shared epilogue. The static
projection stops at 0x63bf6fd or timed entry 0x63bf720. P, T and L
record pause with busy sample, trylock and limit load respectively.

## Reproduce

From root, Python 3.12.3, Capstone 5.0.7, pyelftools 0.32 and Rust 1.95.0
on Linux x86-64. Locked offline Cargo and rustc edition 2021 -O.
Only reconstructed Rust executes. tests.log removes checkout prefixes.

```sh
export PYTHONPATH=work/i39libs
p=research/work-items/RE-001-node115-part-foundation-30-proof
bash "$p/interval-pair/check.sh" spin-lock
for i in interval-scan deferred-visit shard-visit timed-lock; do
  python3 -B "$p/$i/replay.py" | diff "$p/$i/offline.log" -
done
(cd "$p/spin-lock" && sha256sum -c MANIFEST.sha256)
```

## Implementation and comparison

435/435 traces matched including changing budgets, signed extremes,
counter wrap, busy skips, success at pause 601 and exhaustion before
602. Five mutations diverged. Finite schedules only, with eventual
success for persistent -1. No native locking, scheduling, index wrap
test, compiled Rust identity, masks, two-build or whole-data closure.
The existing native dependency comparison covers the parent. No new
registration or gate requested. Next identify the initialization writes
to the CPU and spin-limit words that determine the live loop policy.
