# RE-010 #3924 internal rotations during referral replacement

Action-dispatch on Linux x86-64 artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base f169e0788fbb9f72dbaf48028c2f4b1295b984f8. Independent Rust in
src/node115-referral-code/index/insert/threshold/replace.rs.

## Evidence

offline.log contains readelf FDE bounds and Capstone instructions at
ELF VAs (file offset VA minus 4096). Follow replace-leaf and
replace-separator from 3c19c32 through 35b8dd0 to 35a2640. After the
merge-leaves path, 35a2c61 reaches 35a2cee for a parent below five.
35a2d07 selects by parent slot. Including one separator, totals of at
least twelve at 35a2d6d or 35a2e02 call 35273b0 or 3529160 with
5 minus deficient length. For valid trees one removal needs one row.
3527614..3527636 shifts right edges and copies the left tail.
352939a..35293c1 copies from the right and closes its gap. Both rewrite
child parent and slot fields. The copy/move slots match merge-leaves.
The staged Rust rotation keeps earlier predecessor and leaf edits.
The Python oracle instead repartitions sorted runs, deriving all edge
assignments by rank and checking both live indexes and heap membership.

## Replay at this change from repository root

Python 3.12, binutils 2.42, Capstone 5.0.7, rustc 1.95.0. Synthetic
Rust only via volume-deque run_probe (--edition=2021 -O), lock unchanged.
For before.log use base Rust and base rotate/oracle.py with the new
fixture driver, filtering replay output with grep ' foreign '. The
311-row fixture uses multiplier 301 for right borrowing, others 827.

~~~sh
d=research/work-items/RE-010-node115-referral-code-source
p=$d/rotate-branches
python3 $p/replay.py | diff - $p/offline.log
python3 $d/merge-leaves/replay.py
python3 $d/replace-separator/replay.py
cargo test --offline --locked --quiet --manifest-path src/node115-referral-code/Cargo.toml
sha256sum -c $p/MANIFEST.sha256
~~~

## Results and limits

1,184 to 1,280 matched updates out of 1,304. Added 72 left and 24 right
borrows, including 16 separator removals. All 1,304 foreign requests
rejected without writes. 24 new instruction mutations rejected plus
25 inherited. No captured execution, masks, compiled identity or gate.
Assumes disjoint valid trees. Next resolve the 24 deferred updates at
121 rows through internal merge and empty-root handling at 3712ecc.
