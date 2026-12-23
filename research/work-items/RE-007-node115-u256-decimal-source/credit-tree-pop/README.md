# RE-004 #3908 | Assets | Credit tree removal and conversion

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base d49a0d625398b8206b55ffe38efbdd3c30eab800 covered only deque removal.
Independent MIT Rust in src/node115-u256-decimal-scale/src/lib.rs now
models both representations in CreditQueue. No dependency changes.

## Evidence

Change types: non-ui

Proof of change: [ELF VA exports](offline.log) retain readelf FDEs, raw
bytes (file offset VA minus 4096) and selected Capstone instructions.
The three [caller xrefs](../dated-credit-drain/offline.log) at 2c73b4e,
54885ce and 548b70e enter 2dcfda0 or 4de3d10. NEG overflow selects the
tree for the first word 1<<63. The first path descends child +90 hex
to a nonempty leaf (+8e count), index zero, then calls 26e0e60.
The second delegates descent to 51d9930. The zero-height exits of
1d639c0 and 4d324a0 lead to 1d56390 and 4d24f70 (first 156 bytes
exported). They read key +60 and value +8 hex and slide the separate
arrays via memmove. The take helpers decrement tree length before
2dcfee0 / 4de3d55 test unsigned below 32. A null root also reaches
this test. At 2345320 / 5b863b0 the collectors pack iterated pairs at
stride 16. Iterators 2450bb0 / 51e0e30 descend left and advance
through successors. The pop wrappers install the buffer with zero
head and return the saved EAX/RDX pair. These are logical container
inferences for well-formed inputs. Supply signed chronological keys,
an assumption about insertion order outside these removal paths.

Test results: Both builds matched 14550 steps each against consecutive
packed days across year zero, sizes 0 through 96, three insertion
orders and two extra empty pops. The oracle uses the decoded threshold,
position and remaining count. Boundary counts in the log identify
steps where <=32, pre-removal testing or reversed conversion would
change the expected variant or front. Five existing crate tests passed.

Runtime logs: [static analysis and Rust comparison](offline.log),
[offline Cargo](tests.log). No captured execution.

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7, GNU readelf 2.42,
rustc 1.95.0, edition 2024, opt levels 0 and 3. From repository root

~~~sh
d=research/work-items/RE-007-node115-u256-decimal-source/credit-tree-pop
python3 "$d/replay.py" | diff -u "$d/offline.log" -
cargo test --locked --offline --manifest-path src/node115-u256-decimal-scale/Cargo.toml
~~~

No compiled identity, masks, registration or gate. Rebalancing details,
allocation, invalid trees, unwind paths and comparator identity remain
open. Next connect tree last-date validation and batch accumulation.
