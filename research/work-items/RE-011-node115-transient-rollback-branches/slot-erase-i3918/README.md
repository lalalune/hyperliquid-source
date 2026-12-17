# RE-011 #3918 · erase and restore within one transient allocation

Component evm, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base c49ccc8bafed552e47660114aabdbbb4c8bb14f2. MIT. Prior reserve.rs
276227642b6528094cd04387ed48d2a702f24116120fc6e4ebfa58227169b549
left zero-old records outside the allocation model. Image::erase_zero
now links address lookup, slot hashing, erase metadata and return
projection. Address-growth tracks the live digest after replay.

## Reproduce

Linux x86-64 from root with work/ present, cached physical lockfile
packages and versions in offline.log. No captured execution.

```sh
s=src/node115-transient-rollback-branches
r=research/work-items/RE-011-node115-transient-rollback-branches
for x in slot-image address-growth compact rehash-unwind bucket-release slot-erase; do
 python3 "$r/$x-i3918/replay.py" >work/$x.log
 cmp work/$x.log "$r/$x-i3918/offline.log"
done
for m in "$s/Cargo.toml" "$s/physical/Cargo.toml"; do
 cargo test --offline --locked --release --manifest-path "$m" -- --test-threads=1
 cargo fmt --manifest-path "$m" --check
 cargo clippy --offline --locked --manifest-path "$m" --all-targets -- -D warnings
done
```

## Evidence

ELF VA minus 4096 yields code offsets. offline.log contains both complete
FDEs [0x5be3340,0x5be33fd) and [0x5be1140,0x5be129c). Journal call
0x5be3a0c reaches lookup at 0x5be3355, writer at 0x5be3389 then removal
at 0x5be33ca. See slot-prefix-i3918 for the empty prefix. On a match
0x5be1206 selects the group sixteen buckets behind. Two empty masks
contribute the adjacent run lengths. The unsigned comparison at
0x5be124c chooses FF with growth credit through 15 and 80 thereafter.
Both control copies change and length decrements once. The four loads at
0x5be1265 leave stale payload intact. Tagged result bytes +40..+72
become the caller's value at 0x5be33d5. A miss yields tag zero.

## Comparison and limits

Two rustc -O builds against locked hashbrown 0.17.2 and foldhash 0.2.0.
Initialize a valid 32-bucket image from HashTable bucket positions using
the first slot-handoff seed. For each home test runs of 15, 16 and 28.
The full runs retain 0 through 27 rows before another nonzero journal.
Each erase is repeated as a miss. Derive empty vs deleted independently
from reference capacity changes. Compare payload retention, projected
words, control mirror, counters and address header. After restore compare
all live rows and controls by physical index and check release selection.

Per build 960 address misses, 13,504 tombstones, 480 empty marks,
13,984 repeat misses and 960 restores. 64 ready, 448 compact and 448
grow. At zero growth 13 survivors plus one fit half capacity, 14 plus
one exceed it even on replacement. Four corruptions rejected. Earlier
replays identical and 21 focused tests pass. Valid synthetic images only,
no native allocation or panic behavior. No byte registration or gate.
Next track distinct inner allocations across outer relocation during
mixed-address journal replay.
