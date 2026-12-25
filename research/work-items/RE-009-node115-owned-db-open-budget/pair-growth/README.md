# RE-009 #3910 · Family pair growth and the allocator result layout

Storage, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 9d40d7b656c22aa45f80e2fec536b4421c9c3ac4. Independent MIT Rust
probe of a shared rust-alloc function reached during database open.

## Reproduce

From the project root with the #115 FDE index, Python 3.12.3,
pyelftools 0.33, Capstone 5.0.7, binutils 2.42 and rustc 1.95.0.

~~~sh
set -eo pipefail
p=research/work-items/RE-009-node115-owned-db-open-budget/pair-growth
for i in 1 2; do python3 "$p/replay.py" | diff - "$p/offline.log"; done
~~~

Replay builds grow.rs with rustc --edition=2021 -O --emit=obj
--crate-type=lib and separately with --test in a temporary directory.
Only the independent stub tests execute. No Cargo dependencies or
native allocator linkage. Test elapsed time is omitted.

## Evidence

Change types: non-ui

Proof of change: The earlier pair-collector log records a 266-byte
ThinLTO candidate for a 233-byte FDE. This separate probe closes the
extent and every placed byte without changing that build. A tagged
result with distinct success and error payloads explains the different
writes at +8 and +16. The Rust union and names are inferred. The
machine layout and dispatch are observed for this compiler and target.

Runtime logs: offline.log contains source and target bytes, raw
differences, assembler operands, slot bindings, FDE records and tests.
Addresses are ELF VAs. Text file offsets subtract 0x1000.
The collector sets alignment 8 and stride 32 at 0x5c417d5 and
0x5c417da, then calls 0x5c415c0. Reserve passes the old capacity,
pointer and selected count to 0x5c414d0 at 0x5c4161f. After success
it stores the returned pointer and selected capacity. Failure loads
the two payload words for the error handler through 0x64df498.

## Implementation and comparison

The complete range [0x5c414d0, 0x5c415b9) rejects unsigned multiplication
overflow and sizes above 2^63 minus alignment. It writes tag 1 and zero
at +8 on this path, leaving +16 unspecified. Zero capacity and zero
bytes yield the alignment sentinel without a call. Otherwise nonzero
capacity selects resize. Alignment at most 16 and at most the byte size
selects ordinary allocation, as does a zero trailing-zero count. For
the other calls the mode is the trailing-zero count. Null returns keep
alignment and size under tag 1. Success writes pointer and size under
tag 0. The aligned resize entry at 0x635a790 clears ECX before its
tail jump to 0x6350210.

Test results: Two builds agree. Raw 221/233, placed 233/233. Apply
only four object GOTPCREL fields at offsets 111, 125, 168 and 179,
each slot minus field VA minus four. No masks. All 233 single-byte
mutations and two substitutions of valid alternate slots failed.
Eleven Rust cases cover overflow, the inclusive size bound and its
successor, sentinel, pair allocation and growth, both alignment
thresholds, aligned resize and two null results. Some cases exercise
generic helper paths outside the pair caller's fixed layout.

## Results and limitations

The existing node115-coll-w12-5c414d0 window already accounts for these
dependency bytes. No duplicate registration, first-party credit or
gate requested. The probe verifies an ABI hypothesis separately from
the original pair-collector compilation. Native allocator internals,
integrated codegen, unwind identity and whole-ELF layout remain open.
Next check whether the reserve caller's capacity and pointer writes
and its error edge reproduce with this helper in one Rust build.
