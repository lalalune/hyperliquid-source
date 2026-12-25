# RE-004 #3908 — Which tag 418 overflows precede spot scheduling?

Assets, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base f1f0aa058ef2b5354871241e0b44789dc315d9f9. ELF virtual addresses.

## Reproduce

From repository root with work/ present, synthetic inputs, no captured execution

```sh
p=research/work-items/RE-004-node115-spot-quantity-removal-replay
for d in tag418-schedule scheduled-signal; do
    bash "$p/$d/run.sh" >work/"$d".log
    cmp work/"$d".log "$p/$d/offline.log"
done
cargo test --offline --locked --manifest-path src/node115-spot-scalar-conversions/Cargo.toml
```

## Evidence

aggregate.py reuses the event interpreter to check the FDE
[0x2d301b0,0x2d3082e), location records and relocation of slot
0x64e4ea8 to 0x4524e40. The hook records RSI and checks low EDI
zero. The four distinct RSI values resolve to two source lines
in l1/src/qtys/mod.rs. See offline.log for decoded data, raw instructions,
the replay stream digest, a sample and exact tool versions.

| Addition (inferred role) | Location VA | Line |
| --- | --- | --- |
| Row amount | 0x642d228 | 831 |
| Row fixed | 0x642d3e0 | 833 |
| Stored amount | 0x64374f8 | 831 |
| Stored fixed | 0x6432f40 | 833 |

Row stride is 648. Both additions at +608 and +616 can report
before comparing +600 with the first key. A mismatch discards
the sums but preserves the calls. The unsigned total must be nonzero
and at most the fixed sum. Destination additions at +48 and +56
saturate independently. Even rejection reaches 0x2d3042c. A lookup
miss skips this edge. The event interpreter checks all five arguments
and the continuation replay uses the resulting 104-byte state.

## Implementation and comparison

Previously accumulate_side_two discarded diagnostic information and
the tag 418 inner-store path needed supplied times. In
src/node115-spot-scalar-conversions/src, lib.rs now reports each
overflow via QuantityOverflow while retaining the numeric API.
indexed.rs joins journal_tag418 to schedule_spot_quantity. No dependency
or Cargo.lock change. The model assumes diagnostics return normally.

## Results and limitations

Two optimized builds each passed 395 cases (five misses, 180 queues,
105 trigger and 105 running removals), repeated with out-of-range
metadata. The 170 inputs with overflow produced 440 diagnostic calls
per normal pass, checked in order, including repeated saturation and
mismatched keys. Reversing a six-call trace or corrupting either
surviving total failed. All 22 crate tests and scheduled-signal replay
passed. As in scheduled-signal, the comparison uses separate static
machines, preallocated synthetic rings, modeled outer helpers and active
journal fields. It excludes diagnostic internals, unwind paths, allocator
failure and native descriptor identity. No machine code comparison,
masks, registry request or gate claim. Next connect the clear-bit path
at 0x2d302f3 to the same scheduler alongside tag 200 conversion.
