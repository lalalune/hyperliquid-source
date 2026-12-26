# RE-009 #3923 · Price and stake collector at 0x3d6c790

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF VAs. The captured file is read as data. No probe is executed.

The [weighted median](../RE-009-i3923-abci-dec25-weighted-median/README.md)
calls this function at `0x41f9863`. The corresponding instruction is a direct
call in the previously matched caller. The compiler symbol is the alloc
`SpecFromIterNested` implementation for a vector of price and stake pairs.
This agrees with the [alloc ownership review](../RE-001-node115-open-lead-rulings/rulings.tsv).
The window is a rust-alloc dependency under foundation. Its caller is ABCI.

## Source and result

The median packet's original collector compiled to 1,475 bytes here.
Moving the address copy ahead of the price check gave 1,313 bytes. That
version still inlined the tree search. [collector.rs](collector.rs) uses
the original probe with a separate search call. Its handle represents
a leaf pointer, height and slot. A matched slot indexes the value array
after the leaf's parent word. Capturing the extra reference matters:
replacing the `kept;` statement with `let _ = kept;` changed the load
at body offset 41 from displacement 24 to 16.

The 1,033-byte object function and target FDE have equal extents.
1,000 bytes match before placement, including all 997 outside nine
four-byte call fields. The exception table also matches.
[check.py](check.py) uses symbol roles to resolve the two tree calls
to `0x35be880`, the two deque searches to `0x4553fd0`, the reserve call
to `0x43bd910` and the unwind stub to `0x63f0a50`. Allocation, allocation
failure and release each use the unique GOT slot for the corresponding
target. It writes each displacement as reference + addend − field VA.
The independent comparison in the vote-step verifier decodes the actual
destinations and checks callee labels, extents and the unwind import.
The placed result matches 1,033/1,033 bytes without masks.

The leaf search is a call boundary with an external declaration. Its
implementation and the nominal source types are not recovered here.
This result covers one compiled function. It does not prove the full
median's behavior, whole-program linking or a component gate.

## Reproduce

Run from the repository root on Linux x86-64 with rustc 1.95.0 and
the project's Python dependencies. Two clean temporary directories use
the median packet's locked Cargo workspace, jemalloc declarations and
quantity model. Only the crate root is replaced.

```sh
python3 -B research/work-items/RE-009-i3923-median-collector/check.py --rebuild
python3 -B tools/run_tests.py tests --only tests/test_abci_median_collector_115.py
```

The unlinked code, relocation records and exception bytes are in
`object.bin` and `object.json`. The placed bytes and call bindings
are in `placed.bin` and `comparison.json`.
