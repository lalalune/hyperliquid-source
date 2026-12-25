# RE-001 #3929 · How does builder cleanup reach both driver and receiver?

Foundation / node-runtime, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 8c1ea796f8c90fd92e1557b6cd19d1aa0f6a8802.

## Replay at repository root

```sh
d=research/work-items/RE-001-node115-entry-start/driver-pair-5cf8640
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 "$d/replay.py" >work/pool.log && cmp work/pool.log "$d/offline.txt"
```

Python 3.12.3, Capstone 5.0.7, pyelftools 0.33, readelf 2.42,
rustc 1.95.0 --edition=2021 --crate-type=cdylib -O
-Cllvm-args=-inline-threshold=500 --emit=obj pool.rs twice.
Also rustc --edition=2021 --test pool.rs with --test-threads=1.
Only synthetic tests run. No Cargo dependencies. Replays the earlier
receiver packet and imports its Rust module directly.

## Evidence

Catalogue names suggest Builder::build and BlockingPool drop. Linear
decode of [0x5cf9600,0x5cfa8b1) finds two direct calls at 0x5cfa81a
and 0x5cfa87f with RDI from rsp+80. This is a static xref count.
The prior receiver comparison left the caller and driver order open.

At [0x5cf8640,0x5cf874c) EDX receives 1000000000 before the call
to 0x5cf3fe0. Option<Duration>::None reproduces that register value.
An extra timed entry keeps the Rust argument general. The probe's
shutdown forwarding body stands in for this boundary only. Its bytes
and the timed entry are excluded. The target shutdown FDE is checked.

If shutdown unwinds, 0x5cf871d still decrements the first field's
strong count. Both final decrements resolve through RELATIVE
0x64e17e0 to the earlier driver-owner comparison at 0x5ce8b70.
An exception from normal driver release enters 0x5cf86f6. Both
cleanup paths join at 0x5cf8732 and pass field +8 to 0x5cf8750.
Normal receiver cleanup is inline. Its two callback failures enter
0x5cf86fb and still release the optional reference via 0x64e17e8
on last ownership. The shared destination is 0x5ce84d0.

## Comparison and limits

The inline threshold permits normal inlining while retaining the cold
call. This is a compiler witness, with no inference of original flags.
offline.txt records 242/268 raw and 268/268 placed for pool plus
178/190 raw and 190/190 placed for the local outlined receiver
[0x5cf8750,0x5cf880e). All 13 relocation fields resolved, no masks.
LSDA 48/48 and 32/32. One bit flipped per byte across both functions
and tables gives 538 negative controls. The 24 pool cases vary driver
and receiver ownership and single failures at shutdown, driver release
or receiver callback. They check order, flags and surviving counts.
Assume valid live pointers, exclusive cleanup and no double panic.

Base make verify passed. Base make catalogue-check reported stale
research/catalogue/byte-coverage.json with no tracked edits.
Existing node115-tokio-scheduler windows cover both functions.
No registration or gate requested. No integrated build, runtime
reachability or table installation claim. Next trace the shutdown
transition at 0x5cf3fe0 into the sender release.
