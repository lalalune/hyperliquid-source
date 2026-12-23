# RE-004 #3908 dated asset credit drain

Assets, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base b7ea1963d4d23c489f9770ad7a315e2ce60c8ac5 stopped after flagged
credit. Independent MIT Rust in src/node115-u256-decimal-scale/src/lib.rs
adds drain_credits for the deque variant. Cargo.lock unchanged.

## Evidence

Change types: non-ui

Proof of change: [Offline export](offline.log) gives readelf FDEs,
relocations and Capstone cuts at ELF VAs (text file offset VA minus
0x1000). The branches at dispatch blocks 2c738de, 5488313, 548b453
select this path for a first word other than INT64_MIN. At 2c73ab4,
54884e4 and 548b624 the wrapped last index uses capacity, pointer,
head and length at +0/+8/+16/+24 with stride 16. A nonempty queue
passes the last date and negated span to [64e0aa0]. The span defaults
to zero on failed u32 narrowing. Above 2^31 or on zero return, control
goes to the NaiveDate subtraction overflow diagnostic before +0x40
is cleared. Rust exposes this as DateOverflow.

The mode comparisons at 2c7367e, 54880b5, 548b1f9 select count 2
and minimum length 3 for byte 2, otherwise 30 and 38. The calls at
2c73b4e, 54885ce, 548b70e reach 2dcfda0 or 4de3d10. Both ring
arms decrement length and advance head modulo capacity, reading the
old front at offsets 0 and 8. Zero EAX skips addition even though
the entry was consumed. Unsigned carry calls [64e4ea8] before saturation.
The nonzero total emits a pair (e.g. stores at 2c736bd and 2c736c1).
Names and VecDeque abstraction are inferred. Empty queues skip date
validation but still take pending.

Test results: Each optimization matched 16896 synthetic cases against
a Python wide-integer model with constants extracted from all three
callers. Includes wrapped queues, 256 modes, 2560 date refusals,
3865 drains and 45159 carries per build. Strict threshold and reverse
pop controls disagree in 1280 and 3092 cases. Five crate tests passed.

Runtime logs: [static replay](offline.log) and [Cargo](tests.log).
Only local Rust reconstruction and synthetic fixtures ran.

## Reproduce

Repo root on Linux x86-64, Python 3.12.3, Capstone 5.0.7,
GNU readelf 2.42, rustc 1.95.0 at opt levels 0 and 3.

~~~sh
p=research/work-items/RE-007-node115-u256-decimal-source/dated-credit-drain
python3 "$p/replay.py" | diff -u "$p/offline.log" -
cargo test --offline --locked --manifest-path src/node115-u256-decimal-scale/Cargo.toml
~~~

No identity comparison, masks, registration or gate. The tree variant,
date helper internals, unwinding, allocation and overflow hook effects
remain outside scope. Next recover the date predicate for valid words.
