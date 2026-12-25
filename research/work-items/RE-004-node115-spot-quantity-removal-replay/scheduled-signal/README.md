# RE-004 #3908 — What survives a scheduled signal on a shared spot key?

Assets, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 5937d964f96a08e2f63561ce9e4283ded7dec3fb. Static ELF VAs throughout.

## Reproduce

From repository root with work/ present, Python 3.12.3, binutils 2.42 and rustc 1.95.0

```sh
p=research/work-items/RE-004-node115-spot-quantity-removal-replay
for d in scheduled-signal signal-journal removed-trigger; do
    bash "$p/$d/run.sh" >work/"$d".log
    cmp work/"$d".log "$p/$d/offline.log"
done
cargo test --locked --offline --manifest-path src/node115-spot-scalar-conversions/Cargo.toml
```

## Evidence

The time-replay interpreter checks FDE [0x2d30eb0,0x2d3152e), the
helper slots, constants and relative calls. It interprets lookup through
return using synthetic single-account ring descriptors. The signed date and
unsigned subfields at 0x2d31122 choose the time. At 0x2d31338 the running
value gets its time and saturating count update **before** the decision
between 0x2d31455 (signal) and 0x2d31517 (queue). See offline.log for
bytes, branch targets, tool versions, stream digest and one sample.

oracle.py supplies the actual post-call-boundary 104 bytes from that
scheduler to a separate static replay of [0x2d32af0,0x2d32dde) with the same
key, account and context clock. It checks the reason via the timing
interpreter and projects only its active word. The removal call at
0x2d32b38 tries the trigger first. The converter hooks check the exact
removed input and use separately interpreted views with empty asset
links. See sibling signal-journal for the two view ranges and layout.
Queue evidence ends at the 40-byte argument, compared to one Rust heap
insert. These are composed interpreters with synthetic addresses, modeled
outer lookup, allocation and libc, without captured execution.

## Implementation and comparison

Previously schedule_quantities operated on one inner store and took
precomputed times. In src/node115-spot-scalar-conversions/src,
indexed.rs now exposes schedule_spot_quantity across both accounts,
using the clock ordering shared with dispatch_quantities in lib.rs.
Existing Cargo.lock, no dependency change. Role names are inferred.

## Results and limitations

Two optimized builds agreed on 85 inputs. There were five misses, 20
queues, 30 running removals and 30 trigger removals. All 30 shared hits
retained the exact advanced running row. Cases include a date rollover,
maximum clock, counts at saturation, equality with the quantity limit
and an infinite interval. Each repeats with pair 7 out of range in
Rust to check deletion before metadata failure and no lookup on queue
or miss. Flipping count, queue time or journal reason failed comparison.
The field comparison skips inactive payloads, padding and native string
descriptors. No compiled identity, normalization, registration or gate
claim. Next check how tag 418 totals affect these same decisions at
0x2d3042c, including rejected aggregates and overflow.
