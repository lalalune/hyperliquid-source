# RE-004 #3908 assets | Signed date entry before credit

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base ae384910c2f8effa25f8d23284cb1e4b605bbf89 required the caller
to resolve an arbitrary slot. Independent MIT Rust CreditQueue::credit_date
in src/node115-u256-decimal-scale/src/lib.rs resolves it from the queue
and packed date. No dependencies or lock changes.

## Evidence

Change types: non-ui

Proof of change: [Static export](offline.log) records ELF VAs, raw bytes
(text offset VA minus 4096), readelf FDEs and direct xrefs from 2c738ba,
54882ef and 548b42f. The existing RE-008-node115-l1map-entry-global-layouts
comparison identifies the search specialization. Here the question is
its effect on [flagged credits](../flagged-row-credit/README.md).

In both entry bodies (2dbbe70 and 4dc7560), +0x2a tests negation
overflow for the tree tag and +0x31 tests unsigned length below 32.
This conversion precedes lookup, including hits. The ring search
24c7e50 or 57f5390 uses signed CMOVG in both slices. Zero RAX skips
promotion at entry+0x165. On miss, +0x170 skips promotion through
length 63. The converted tree rejoins lookup at +0x29e. SETL/SETG
at +0x2d9/+0x2dd compare signed 32-bit dates at node+0x60 onward.
Entry tag one selects occupied. Helpers 2423900 and 4da5440 pass
zero for both vacant insertions and return the value at node+8+8*i
or buffer+8+16*((head+i) mod capacity). The date slot and the later
pending word at queue+0x40 are separate. Logical container conversions
assume successful standard allocation and unique, valid ordered dates.

Test results: Both builds matched 584 whole-queue results each including
wrapped rings, zero inserts, repeated keys, carry callbacks and bypasses.
An independent year-indexed model uses the target year flag table and
decoded thresholds. Promoting hits changes 27 cases and unsigned
sorting changes 530. Five crate tests, 173 prior instruction checks and
six earlier replays passed. A preliminary standalone unregistered
VecDeque binary_search_by trial with u32 keys and signed comparison
produced 327 bytes against 325 at 24c7e50. No identity credit or masks.

Runtime logs: [replay](offline.log), [focused test excerpts](tests.log).
Only locally compiled Rust with synthetic inputs executed.

## Reproduce

Linux x86-64 repo root, Python 3.12, Capstone 5.0.7, GNU readelf 2.42,
rustc 1.95.0 edition 2024 opt levels 0 and 3.

~~~sh
set -eo pipefail
p=research/work-items/RE-007-node115-u256-decimal-source
cargo test --offline --locked --manifest-path src/node115-u256-decimal-scale/Cargo.toml
python3 "$p/verify.py" --target artifacts/node/115/hl-node
for d in "$p"/{metadata-weighted-rows,flagged-row-credit,dated-credit-drain,credit-date-shift,credit-tree-pop,credit-tree-drain,credit-date-entry}; do
    python3 "$d/replay.py" | diff -u "$d/offline.log" -
done
~~~

No registration or gate requested. Internal tree balancing, allocator,
panic and diagnostic effects remain open. Next bind the iterator's asset
and value pointers to publication, credit and pending consumption.
