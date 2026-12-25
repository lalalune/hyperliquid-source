# RE-001 #3906 Foundation spin limit readback

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 5ac771cdb4de846e7784ec4c335084955a6bb3cb had the store and spin consumer.
src/node115-billion-remainder/lib.rs adds independent read_spin_limit behavior.

## Evidence

offline.log includes the complete FDE-bounded ELF VA range
[0x6370d10,0x6370f27), raw instructions, stack check PLT binding and
two R_X86_64_RELATIVE records pairing mutex_max_spin and this entry.
0x6370d33 resolves the qword at 0x64ffc98 shared by the 0x634b7c9 store
and spin loop. With a stable stack guard, either new argument nonzero
returns 1 before reading output. Missing either old argument succeeds
without output. Exact length 8 writes the qword and succeeds. Other
lengths copy the low min(length,8) bytes, store that count and return
22, including oversized requests. For a capped eight, the next aligned
word is 1..8 bytes ahead, leaving zero whole words at 0x6370dbb.
This excludes the unrolled loop. Smaller copies overlap head and tail.

## Reproduce

Run from root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7,
pyelftools 0.32 and rustc 1.95.0 edition 2021 -O. Only rebuilt Rust runs.
tests.log records the following checks with PROJECT replacing the checkout.

```sh
set -eo pipefail
export PYTHONPATH=work/i39libs
p=research/work-items/RE-001-node115-part-foundation-30-proof
bash $p/interval-pair/check.sh spin-readback
for i in interval-scan deferred-visit shard-visit timed-lock spin-lock affinity-count spin-option; do
  python3 -B $p/$i/replay.py | diff $p/$i/offline.log -
done
(cd $p/spin-readback && sha256sum -c MANIFEST.sha256)
```

## Implementation and comparison

4,104/4,104 matched across nine setter tokens, eight pointer combinations,
19 lengths and three new lengths. Five immediate mutations diverged.
The static projection groups branches and copy operations, assumes valid
disjoint storage and tests untouched bytes with a sentinel. No concurrency,
name traversal or stack failures modeled. The existing 535-byte native
jemalloc catalogue match is unchanged. No Rust byte identity, masks,
two-build claim, registration or gate. Next resolve the opt parent index
and lookup dispatch to the relocated record.
