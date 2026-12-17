# RE-011 #3918 encoded spot membership before reverse resolution

Component evm, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 3f48b10a5548356ef9f898c3870d5bc848f4de5e.

## Reproduce

Run from the repository root at this revision with logged tools,
offline dependencies and unchanged src/evm/Cargo.lock.

```sh
q=research/work-items/RE-011-i3918-precompile-routing/spot-encoded-membership
bash "$q/replay.sh" >work/member.log && diff -u "$q/offline.log" work/member.log
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

For before.log use bash "$q/check.sh" at base with absolute q
from the packet checkout. Only unchanged test helpers are used.
The debug failure stops the baseline before release.

## Evidence

Change types: non-ui
Test results: 29 EVM tests per build at base, then 32 per build after rebase onto 32182e7b958048dfaf7ac2de467d468d760bab63, replay including admission, callback, context, exclusion and direct and encoded miss oracles. Standalone imports warn about unused fixture helpers.
Proof of change: src/evm/src/precompiles.rs checks the selected count before projecting reverse state. src/evm/tests/spot_dense.rs exercises a count ending at the last byte, one-byte truncation, upper count bits, out-of-range token and singleton requiring further reads.
Runtime logs: before.log records 6192 mismatches. offline.log includes source hashes, ELF VA bytes, FDEs, relocation records and both independent Rust builds. No captured execution.

## Observation and comparison

0x38e3767 passes state+16 to 0x46aac00. Its call at 0x46aac29
reaches 0x46aa570. After a pair hit the selector at 0x46aa6d3
loads the member at +24 or +56. The token bound at 0x46aa6dc
branches to a separate indirect call at 0x46aa737 on failure.
The adapter leaves that outcome unresolved (None). In bounds,
0x46aa6e2 scales by 344 and 0x46aa6e9 reads the qword count at
+96. Inequality skips the pointer and spot loads. The second
comparison feeds sete at 0x46aa5bb, so a clear AL reaches tag
0x195 via 0x46aac36 before reverse lookup. See ../spot-read-0808
for the formatter path.

vectors.py extracts member offsets, stride, count field, comparison,
branch destinations and error data. Both sides of pair 3 use three
member layouts and 258 non-singleton counts each, including 2^32+1.
The oracle varies one versus two pair records and both snapshot
interfaces with missing spot, membership payload, book and reverse
storage. Both builds have zero mismatches over 6192 comparisons each.

## Limitations

Assumes valid dense indices. Successful singleton resolution still
projects unrelated rows. Native probing, panic and cleanup semantics,
compiled identity and helper closure remain open. No masks, placement
or gate requested. Shared catalogue check returned 2 for stale README.md.
Next isolate stored-token reverse mismatches before unrelated rows.
