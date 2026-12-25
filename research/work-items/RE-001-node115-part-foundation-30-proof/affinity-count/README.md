# RE-001 #3906 Foundation CPU count feeding the slow lock

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at source base e8b94e1fe98af09250912967eec52ea37a9a4819.
Previously spin_lock required a supplied CPU word. The new spin_cpu_count
in src/node115-billion-remainder/lib.rs reconstructs its production after
entry to the affinity block. The probe feeds that word into spin_lock.

## Evidence

offline.log gives raw ELF VA instructions, FDE headers and body hashes.
At 0x634f2c4 the scratch address is rsp+16. The PLT relocations bind
sched_getaffinity(0,128,scratch) and __sched_cpucount(128,scratch).
The first result is overwritten without a branch. Only count -1 selects
one via cmove. The dword store at 0x634f306 and address calculation at
0x63bf6a5 resolve to 0x6511730. Exactly one jumps to 0x63bf720.
Zero permits spinning. The last probe column records acquisition with an
immediately successful try, so zero there means bypass.

## Reproduce

Linux x86-64 from root, Python 3.12.3 with Capstone 5.0.7 and pyelftools
0.32 on PYTHONPATH, rustc 1.95.0 edition 2021 -O and locked offline Cargo.
Only reconstructed code runs. tests.log replaces the checkout with PROJECT.

```sh
export PYTHONPATH=work/i39libs
d=research/work-items/RE-001-node115-part-foundation-30-proof
bash "$d/interval-pair/check.sh" affinity-count
for i in interval-scan deferred-visit shard-visit timed-lock spin-lock; do
  python3 -B "$d/$i/replay.py" | diff "$d/$i/offline.log" -
done
(cd "$d/affinity-count" && sha256sum -c MANIFEST.sha256)
```

## Implementation and comparison

3,087/3,087 target instruction projections agree including all counts
0 through 1024 across three affinity statuses and synthetic signed edges.
57 of these repeat for representative output and four mutation witnesses.
No OS calls, prediction of failed-call scratch contents, side store at
0x634f2d0, mode dispatch or concurrency modeled. No Rust byte comparison,
masks, two-build result, registration or gate. Next resolve the signed
option store feeding the spin limit.
