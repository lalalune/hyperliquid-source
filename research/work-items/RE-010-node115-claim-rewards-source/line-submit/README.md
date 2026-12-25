# RE-010 #3924 claimRewards line submission

Action-dispatch, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
At e34e06e9ad9ac4749d3e3cadcfc6e8cda10c2e8e the rolling writer passed a
terminated line to an opaque callback. Independent MIT Rust in
src/node115-claim-rewards/writer.rs now implements that callback as
LedgerBackend::submit, sharing partial-write handling with post_flush.

## Reproduce

Run at repository root on Linux x86-64 with the crate lockfile, GNU readelf
2.42 and Python, Capstone and rustc versions in static.log. Only the
independent implementation runs. The probes use synthetic in-memory IO.

~~~sh
set -eo pipefail
c=src/node115-claim-rewards
d=research/work-items/RE-010-node115-claim-rewards-source
for mode in '' --release; do cargo test --locked --offline --manifest-path $c/Cargo.toml $mode; done
python3 -B $d/verify.py | diff $d/verification.json -
for x in immediate-writer writer-rotation rolling-ledger backend-prepare lazy-buffer post-flush line-submit; do
  python3 -B $d/$x/replay.py | diff $d/$x/static.log -
done
for x in . backend-prepare lazy-buffer post-flush line-submit; do sha256sum -c $d/$x/MANIFEST.sha256; done
~~~

## Evidence

static.log retains ELF VA bytes, exact FDE hashes and relocation rows.
0x50e2600 calls [0x14c37f0,0x14c389b) with backend, sample, data and length.
0x14c3807 obtains the buffer. Strictly below spare capacity, memcpy appends
directly. Otherwise slot 0x64e0010 selects [0x1533d60,0x1533e75).
Its unsigned jbe skips preflush on equality. Above spare capacity, a
failed drain exits at 0x1533e47 before handling incoming bytes. At or
above total capacity, direct writes advance on partial progress, retry
errno 4 and stop on zero or other error. The incoming suffix is never
queued. Smaller lines append. Both success and error disposal at
0x14c3894 join 0x14c3838. Slot 0x64e0008 checks backend +56 against the
sample and a true result drains again, discarding any error.

## Results and limitations

tests.log records 31 passing tests per profile. The branch model compares
all offered byte slices, interval check order (empty marker) and pending
suffix for capacity four, lengths 0..4, incoming sizes 0..6, both timer
outcomes and all 125 three-response scripts (full, one, zero, EINTR, EIO).
Both builds matched 8750/8750. Forcing preflush on equality, buffering a
capacity-sized line, skipping the timer after failure and changing direct
retry errno broke 1000, 662, 3692 and 840 traces respectively.
Valid write counts and normal returns only. The private flag spans the
drain loop in Rust, while the target toggles it per buffered syscall.
No claim for unwind, error objects, actual IO, layout or compiled identity.
No normalization, registration or gate. Next resolve 0x154ce40's timer.
