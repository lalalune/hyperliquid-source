# RE-010 #3924 occupied code leaf replacement

Action-dispatch on Linux x86-64 artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base e58411f2f9e32b0cdef5431378b2d74c07a6a5fd. Independent Rust in
src/node115-referral-code/index/insert/threshold/replace.rs exposed as
threshold::modify. Existing occupied::modify remains the deque projection.

## Evidence and inference

offline.log records selected ELF VAs (file offset VA minus 4096) and FDE
extents. 3c19c32 calls 39023e0 with the old record. The ordered key walk
passes the hit through 3712e80 and 35b8dd0. For height zero 35b901d calls
35a2640. The memmove relocation and operand scales imply two left shifts
of n-index-1 elements, 24-byte strings from +8 and 20-byte owners from
+110 hex. New length above four bypasses repair. 3712ec8 decrements total
before the unsigned test at 3c19c5b. At least 32 remaining rows bypass
demotion. 3c19f48 and 3c1a03f lead back into the lookup and insertion
covered by modify-trees. 3c1a104 replaces the address string, sets quota
and clears the bucket. Only live fields compared. Assumes consistent,
disjoint exact-size nodes and separately owned strings.

## Replay from repository root

Python 3.12, readelf 2.42, rustc and Capstone versions in offline.log.
Only synthetic Rust executes via volume-deque run_probe, rustc --edition=2021
-O. Cargo.lock unchanged. The probe extends the modify-trees builder. The
oracle deletes by sorted rank in independent Python runs, then uses that
packet's target-derived split pivots. Source manifest refresh follows
unchanged historical output for occupied-deques and collision-conversion.

~~~sh
r=research/work-items/RE-010-node115-referral-code-source
for k in occupied-deques collision-conversion occupied-mixed replace-leaf; do
  python3 $r/$k/replay.py | sed 's/ *$//' | diff - $r/$k/offline.log
  sha256sum -c $r/$k/MANIFEST.sha256
done
cargo test --offline --locked --quiet --manifest-path src/node115-referral-code/Cargo.toml
~~~

## Results and limitations

The deque projection deferred all 480 paired-tree writes. Excluding 44
internal requests, 416/436 leaf cases now match both whole live indexes
including all strings, child links and parent slots. 93 required a split
and root promotion. Missing split storage in those 93 and copy aliases in
416 left both indexes intact. The 20 five-key leaf cases remain unsupported.
24 instruction mutations rejected. No captured execution, compiled-byte
comparison, masks, registration or gate. Next trace internal predecessor
replacement, underflow repair and demotion.
