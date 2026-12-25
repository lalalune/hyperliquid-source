# RE-009 #3923 ABCI remaining history after mixed-end consumption

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at 03f80491a8233173d0f1ef8d4164a00648910be8. Addresses are ELF VAs.

## Reproduce

Repository root, work/ present, Python 3.12, Capstone 5.0.7, GNU
binutils 2.42 and rustc 1.95.0. No Cargo or captured execution.

    set -eo pipefail
    p=research/work-items/RE-017-node115-digest-reference-handoff/tree-remainder
    rustfmt --check "$p/remainder.rs"
    python3 -B "$p/check.py" | diff -u "$p/results.log" -

## Evidence

Change types: non-ui

Runtime logs: results.log records the tree-advance replay hash, compiled
bytes after resolving its eight documented relocation fields, visited
descent and finalization instructions, probe source and output hashes,
per-case ordered trace hashes and six single-bit controls.

Proof of change: tree-sequence started with every value live. Here the
0x52505f0 owner receives between zero and n remaining after a prefix
and suffix have been consumed. The 0x51dbd10 advance body first checks
+0x40. With count zero it clears the tag at 0x51dbdc8. A null front
then follows the original root down the left edge at 0x51dbff0 for
the short nonzero heights tested. An existing front skips descent.
Both release upward via +0x420, even when no value is returned.
At 89 entries the empty cuts six and seven select distinct leaves
but the same two ancestors. The leaf-only 0x430 mutation at 0x51dbe2a
survived all four height-two controls because the final node was
internal. Adding the 11-entry case exposed the changed size.

## Implementation and comparison

Test results: 719 ranges, including 105 empty and 519 with both ends
trimmed (overlap allowed). 41217 returned triples and 90840 releases
per static side agree. The second side substitutes the freshly compiled
938-byte advance into the same static caller model. The tree-advance
replay checks the two builds and relocations. Its 55 residual bytes
remain unmatched. No additional masks. The separately executable
probe combines the tree-sequence recorder prefix with remainder.rs,
uses next and next_back before recording, and compares two rustc -O
builds. All ordered size lists agree with both traces.

## Results and limitations

The fixture retains paths to the leaf edges spanning the inclusive
gaps lo through hi for live keys [lo,hi). Removed slots and released
node metadata cannot be read. Pointers, indices and zero flags are
checked statically. Only sizes are observed from local Rust. Same
typed-cell and ABI assumptions as tree-sequence. No claim that the
caller actually consumes from both ends, no reconstruction of the
back iterator, panic propagation, allocator or complete ELF. No new
registration or gate. Next establish which cursor states the upstream
history caller constructs before entering 0x52505f0.
