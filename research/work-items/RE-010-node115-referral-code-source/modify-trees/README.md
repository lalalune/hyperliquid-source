# RE-010 #3924 · Vacant modify through conversion and ancestor splits

Action-dispatch. Linux x86-64 node #115 artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 75e201234ad802a870145cea67a1661e7cb4da42 had only deque modify
(before.log from compiling probe.rs on stdin). Independent Rust in
src/node115-referral-code/index/insert/threshold.rs SHA-256
e240c67d18db5253e62678e6ee880c05b9f6c9a8a6838127e537cd4ae17f1fc3.

## Evidence

ELF VAs, file offsets VA minus 4096. offline.log preserves checked readelf
FDEs and selected Capstone bytes. See modify-deques for the nonzero mode,
length guard and r9 quota flow. The 3c19429 address miss enters the same
vacant path at 3c1967f. Code lookup at 3c196ec follows address lookup.
A collision returns a7 after any first conversion (collision-conversion).
The new quota at rsp+1d8 precedes the representation tests at 3c199e5
and 3c19b19. Tree calls at 3c19a33 and 3c19bc6 lead through 370b7ee
and 370925e to 351a320 and 34fb550. Address and code child parent/slot
stores at 351ac98 and 34fc118 use different offsets. See paired-tree-write
for the bulk layout and root-promotion for separator immediates.

## Reproduce

Root, Linux x86-64 Python 3.12.3, GNU readelf -wf, Capstone and rustc
versions as in root-promotion. volume-deque uses rustc --edition=2021 -O.
No captured execution. Existing Cargo.lock.

~~~sh
p=research/work-items/RE-010-node115-referral-code-source
for k in collision-conversion paired-tree-write mixed-retry paired-tree-continuation root-promotion cascading-insert modify-deques modify-trees; do
  python3 $p/$k/replay.py | sed 's/ *$//' | diff - $p/$k/offline.log
  sha256sum -c $p/$k/MANIFEST.sha256
done
cargo test --offline --locked --quiet --manifest-path src/node115-referral-code/Cargo.toml
~~~

## Results and limitations

2,000 distinct synthetic users and codes in two modular permutations.
At row 65 a collision first converts the address ring alone, then a
successful retry converts the code ring. The oracle tracks sorted runs
at each level, splitting old keys using decoded pivot constants before
insertion. Child IDs follow run order and cumulative fanout. It compares
headers, all live keys, values, copied strings, parent and child IDs,
slot indexes and occupancy at row 65, every hundredth row and every
height change. SHA-256 per serialized Rust line in offline.log.

25/25 snapshots, 6,284 node observations and 46,336 live row comparisons
passed, including height three at 924 and 943. Eight snapshot mutations
and 17 instruction mutations detected. Twenty each of length rejection,
occupied address deferral, copy alias and code collision checked. 15 crate
tests passed. Existing registration uses the same writes with zero quota.

Assumes consistent sorted indexes, opaque allocation IDs and successful
allocation. Unused fields and padding excluded. Seven internal IDs per
side per write. No comparison of compiler output, masks, placement,
authorization, allocator equivalence or full gate claimed. Next trace
occupied modify from 3c19772 through old-code removal and bucket reset.
