# RE-004 #3908 | Assets | Draining across the tree to deque transition

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 782f02033b4e034a3a033e5df80f29ee87e804e3 handled individual tree
pops and deque-only batches. Independent MIT Rust CreditQueue::drain in
src/node115-u256-decimal-scale/src/lib.rs joins both to the date guard
and saturating batch logic. Dependencies and lock unchanged.

## Evidence

Change types: non-ui

Proof of change: [Caller exports](offline.log) retain readelf FDEs and
Capstone cuts with bytes at ELF VAs (file offset VA minus 4096).
The tree arms following 2c7390d, 5488342 and 548b482 test the
leftmost leaf count after following child +0x90 by height. Right
descent instead selects +0x90 + 8 times the count at +0x8e. A missing
root or empty end skips date validation. At 2c73a9a, 54884ca and
548b60a the nonempty paths form +0x5c + 4 times count, the last
key at base +0x60. They join the deque date check at 2c73ae5,
5488511 and 548b651. The negated length-minus-one applies to the
whole queue even for a tree. The zero result branches before pending
is cleared. See [date helper and bounds](../credit-date-shift/README.md).

The [batch count and pending logic](../dated-credit-drain/README.md)
is shared. Calls 2c73b4e, 54885ce and 548b70e pass the same queue
address each iteration. [Pop dispatch](../credit-tree-pop/README.md)
rechecks the tag inside each call, so a batch can finish on a deque.
A small tree below the drain threshold undergoes no conversion.
Container names and signed chronological ordering are inferences.

Test results: Each build matched 4860 calls, 732 tree conversions,
588 batches starting at length >=32 with subsequent ring pops,
10312 carry callbacks. The oracle uses positions in a contiguous
sequence starting at the target minimum date (flag from 46be3b table),
the decoded mode constants and wide sums. Three consecutive batches
per fixture, lengths 0 through 80, five modes and four value profiles.
Using the first tree date would spuriously reject 3508 calls by
subtracting more days than elapsed since the minimum. Repeated minimum
dates in a deque exercise refusal before pending or length changes.
All five crate tests passed. Prior three replays matched their logs.

Runtime logs: [comparison](offline.log), [Cargo](tests.log). Only
synthetic Rust fixtures executed. Initial repository checks passed
doctor and input authentication. Packet verification reported a digest
mismatch for src/exchange/src/perp_trade_limits.rs. Catalogue check
reported unpinned comparison evidence in tools/byte_progress.py:390.
No global registry or other component changes.

## Reproduce

Repository root, Linux x86-64, Python 3.12.3, Capstone 5.0.7, GNU
readelf 2.42 and rustc 1.95.0 edition 2024 opt levels 0 and 3.

~~~sh
set -eo pipefail
p=research/work-items/RE-007-node115-u256-decimal-source
for d in "$p"/{dated-credit-drain,credit-date-shift,credit-tree-pop,credit-tree-drain}; do
    python3 "$d/replay.py" | diff -u "$d/offline.log" -
done
cargo test --locked --offline --manifest-path src/node115-u256-decimal-scale/Cargo.toml
~~~

No identity comparison, masks, registration or gate. Valid native dates
and structurally valid queues only. Allocator, comparator, unwind and
overflow diagnostic effects remain open. Next trace asset key and
pending slot selection between flagged publication and the queue loop.
