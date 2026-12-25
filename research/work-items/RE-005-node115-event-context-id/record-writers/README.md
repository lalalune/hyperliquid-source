# RE-010 #3914 · Linked ledger line and single-event group writers

Linux x86-64 l1-shared, node #115 only, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base f563b8d4bafef0a43f4ea539c7026d70d8f92be4.

## Reproduce

From root with Rust and Cargo 1.95.0, Python 3.12 and pyelftools 0.33.
Compile only. No target or probe execution.

```sh
set -e
p=research/work-items/RE-005-node115-event-context-id
d=$p/record-writers
for i in writers3 writers4; do
  bash "$d/build.sh" "$i"
  PYTHONPATH=$p/record-token-failure python3 -B "$d/check.py" work/i3914/$i/release/block_events_bin
done
sha256sum "$d"/*.log
```

## Evidence and comparison

RE-010-i3917-block-event-drain identified two outgoing symbols but
excluded callee bodies. RE-012-node115-abci-latency-record left other
record types open. The new comparison follows both actual linked calls
through the writer bodies to distinct put instances in one build.
The unchanged drain harness initially inlined Debug formatting (3813
and 1734 bytes). Forcing put out of line produced a GOT call and
478-byte bodies. Keeping both typed put addresses in sends instead
preserves direct calls. Only the scratch harness changes. Existing
Cargo.lock, vendored dependencies, release ThinLTO and saved objects.

[First](first.log) and [second](second.log) retain raw target and linked
bytes, FDE headers, ELF VAs, symbol extents and every four-byte object
relocation (PC32, PLT32 or GOTPCREL). Linked placement varies, including
jemalloc and PLT addresses. Both comparisons give the following counts.

| Target | Raw equal | Equal outside fields | Next call |
|---|---:|---:|---|
| 51ca4e0 | 670/740 | 656/656 | 51ca578 line, 51ca755 group |
| 4e3c5a0 | 439/477 | 437/437 | 4e3c6dc to 50e24f0 |
| 4e3be20 | 439/477 | 437/437 | 4e3bf5c to 50e1d60 |

All ten writer operands per specialization checked by destination,
including four RELATIVE slots and the unwind PLT import. Both writers
use the same flag at 64ffe50. Each selected E8 rejects the other
specialization, truncation and one bit flip in each byte.

## Limits

This establishes compiled linkage for the two routes of record-send.
The Debug sink stands in for JSON. Helper names are inferred, helper
bodies, flag initialization, full data layout, other send operands and
whole ELF identity remain open. Existing windows only. No registration
or gate requested. Next resolve the six cleanup calls and verify the
nested ledger dispatch table against its compiled destinations.
