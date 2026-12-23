# RE-004 #3908 assets | Publication map replacement

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 39a0cf918c8c3b8e50b7122136706b8316da4238 provided only a callback
for publication in src/node115-u256-decimal-scale/src/lib.rs.
Independent MIT Rust now provides Publications::publish and the dated
ring record. No Cargo.lock or dependency changes.

## Evidence

Change types: non-ui

Proof of change: [Raw static disassembly](offline.log) uses ELF VAs,
text file offset VA minus 4096. Calls 2c738a0, 54882d5 and 548b415
pass scratch in RDI, asset+20 in RSI, date in EDX and stack+30 in RCX
(hex offsets). Three words and a flag at value+18 are active. All
three continue on the incoming flag. See [caller](../asset-credit-pass/README.md).

The two 1199-byte FDEs at 2dc53e0 and 4dd2240 share these relative
paths. In the first, NEG overflow recognizes the high-bit-only tree
tag. At 2dc5413 a length below 32 converts before search. At 2dc5566
the 320-byte lookup compares signed keys across the ring split.
Nonzero result and length at least 64 select conversion at 2dc5586.
A smaller miss calls 24bba70 with a 40-byte record. A hit at 2dc5684
wraps head plus index, multiplies by 40 and adds 8. Tree traversal
at 2dc571c reads length +196, keys +168, children +198, comparing
signed words and advancing 32 bytes per value. Both hits converge
at 2dc5796 to return the old two vectors and install both new vectors.
A tree miss calls 26df3a0. Both successful miss paths write flag 2 at
2dc5823. Option models this logically. Padding, return ABI and invalid
flags are excluded. Conversion and insertion helper semantics are
inferred with the existing foundation Wave 4 and alloc comparisons.

Test results: Each build matched 2631 cases including empty, contiguous,
physically split and tree inputs with signed extremes. All displaced and
remaining active fields are checked. The oracle uses independent sorted
keys and the decoded thresholds. Unsigned order changes 2607 results,
promotion on hit 438 and returning the new value 1233. Five crate tests,
173 instruction checks and eight prior replays passed.

Runtime logs: [offline](offline.log) and [regression excerpts](tests.log).

## Reproduce

Repo root, Python 3.12, GNU readelf 2.42, Capstone 5.0.7 and rustc
1.95.0 edition 2024 with opt levels 0 and 3. Only synthetic Rust runs.

~~~sh
r=research/work-items/RE-007-node115-u256-decimal-source; f=src/node115-u256-decimal-scale/src/lib.rs; t=artifacts/node/115/hl-node;
set -eo pipefail
cargo test --offline --locked --manifest-path src/node115-u256-decimal-scale/Cargo.toml |grep -E '^test '
python3 "$r/verify.py" --target "$t"
for d in "$r"/{metadata-weighted-rows,flagged-row-credit,dated-credit-drain,credit-date-shift,credit-tree-pop,credit-tree-drain,credit-date-entry,asset-credit-pass}; do
    python3 "$d/replay.py" | diff -u "$d/offline.log" -
    echo "$d matched"
done
python3 "$r/publication-map/replay.py" | diff -u "$r/publication-map/offline.log" -
~~~

No new registration or gate. The existing foundation windows already
cover both insertions and searches. A preliminary standalone Rust
wrapper over VecDeque::binary_search_by with a four-word payload
(rustc -O --edition=2024 --emit=obj) measured 306 versus 320 bytes.
No aligned credit or masks. Actual typed specialization, caller linkage,
allocator behavior, unwinding and complete code/data identity remain open.
Next check the monomorphized search directly with DatedRow.
