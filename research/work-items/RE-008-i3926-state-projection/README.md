# State row projection on node #115

RE-008, #3926. Linux x86-64 node file
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The file is read only as data. No network activity or captured code execution.

**Behavioral agreement on 36 synthetic cases. Binary identity remains open.**
The node FDE spans 2,298 bytes at 0x5b9fda0..0x5ba069a. The complete Rust
SpecFromIterNested symbol spans 2,305. The range, call frame instructions
and exception table differ. There is no aligned comparison or byte credit.

## What the projection does

The [row-order study](../RE-008-node115-state-row-order/README.md) reproduced
the builder but left its projection external. The state method calls that
builder at 0x2e132b8. It calls this collector at 0x4d54589, before sorting
and deduplication. The iterator occupies 72 bytes followed by references
to a time sample and a context.

[probe.rs](probe.rs) gives a source interpretation of the 128-byte input
rows and 80-byte outputs. It preserves iteration order, copies the
20-byte key and an optional floating-point field, looks up an optional
three-word value under the same key, and appends a nonnegative age.
The lookup map starts at context offset 296. The saved time starts 88
bytes into the input value. The age combines whole seconds and signed
nanoseconds divided by a billion, clamps below zero and maps nonfinite
results to zero. Names and nominal types remain hypotheses. The nine
unused words of the input are opaque.

## What the checks establish

[replay.py](replay.py) uses the repository's offline Python interpreter
for the collector only. The two signed 32-bit conversions are handled
at their specific instruction addresses. The input iterator can be a
pair of ring spans or a tree. The lookup can be a wrapped deque or a
single tree leaf. For each combination the fixtures cover lengths 0
through 8. The interpreted instructions perform the ring walk, tree
search, floating-point operations, allocation request and row copies.
Hooks supply the input tree's next pair, ring search result, comparison
of 20 bytes, synthetic allocation and signed time difference. The time
hook checks both arguments using tokens. It does not implement a calendar.

The independent Rust model uses Chrono and real containers. Its output
agrees with all 144 projected rows across the 36 cases, comparing keys,
presence tags and initialized payloads, including exact floating-point bits.
Absent payload bytes and padding are ignored. Inputs include equal times,
one nanosecond in either direction, negative fractional time, a day,
subnormal values and missing lookups. Other inputs, allocation failures,
unwind behavior and arbitrary tree shapes are outside that comparison.

[records.json](records.json) stores the rows, visited addresses and a
comparison of 18 compiler operands with independently measured node sites.
Offsets differ. For example the first duration call has its field at +236
in Rust and +250 in the node. The Rust build uses the allocator shim from
RE-010-i3924-ad23-liquidate-handlers and the offline Chrono dependency from
RE-008-i3926-timed-ema. Replacing the divisor with a million leaves the
function bytes unchanged but changes the constant pool. The verifier
rejects this control by checking the referenced doubles.

## Reproduce

Use Rust 1.95.0 with the Linux x86-64 target and a native host linker.
The comparison build stops at object files. Only synthetic Rust programs run.

```sh
p=research/work-items/RE-008-i3926-state-projection
python3 -B "$p/verify.py" --rebuild --test-model
python3 -B -m unittest discover -s tests -p test_consensus_state_projection_115.py
```
