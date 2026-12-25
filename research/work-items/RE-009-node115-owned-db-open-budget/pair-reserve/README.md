# RE-009 #3910 · Family pair collection and reserve

Storage, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base ff75b3057bd9a82ee95413467c1af7b34308375a. Static comparison only.

## Reproduce

From repository root with work/index, Python 3.12, binutils 2.42,
pyelftools 0.33, Capstone 5.0.7 and rustc 1.95.0. No Cargo changes.
The replay combines the existing independent iterator-release allocator
and Handle with family-fold/pairs.rs and uses the installed Rust sysroot.

~~~sh
set -eo pipefail
d=research/work-items/RE-009-node115-owned-db-open-budget/pair-reserve
python3 "$d/replay.py" | diff - "$d/offline.log"
~~~

## Evidence

Change types: non-ui

Proof of change: The family-fold rlib reproduces the 343 versus 340
extent mismatch. A std staticlib with ThinLTO reproduces the complete
340-byte collector and binds its four internal callees by symbol in
the same build. The target call at ELF VA 0x5c40a1a enters 0x5c416e0.
The count at iterator+64 is multiplied by 32, rejecting shifted-out
bits or a size above 0x7ffffffffffffff8. Zero takes pointer 8 without
malloc. At 0x5c4178a the second count must exceed capacity to enter
reserve at 0x5c417e2 (length zero, alignment 8, stride 32). Both
reads use the same field. This exceptional edge does not establish
that valid unchanged iterators ever grow. The fold receives the
length address and the collector returns capacity, pointer and length.

Runtime logs: offline.log records complete FDE bytes as disassembly,
raw object bytes, relocations, symbol bindings, slots and the entire
52-byte exception section at 0x3fdb6c. Text file offset is VA minus
0x1000. Exception data uses VA directly. Each four-byte field uses
destination minus field VA minus four. No masks. Layout is supplied.

## Implementation and comparison

Test results: Two identical replays. Collector 302/340 raw, reserve
132/142 raw. Including the three previously examined cleanup and fold
bodies, 1013/1097 raw, 1097/1097 placed across five FDEs. Rejected
37 code mutations and 52 exception data mutations. make verify passed.
On this base make catalogue-check reported stale
research/catalogue/byte-coverage.json before packet creation.

Existing rust-alloc windows include these addresses. Collector source
hash agrees with node115-rust-vendor-w5-rust-alloc-5c416e0. No duplicate
registration or gate. Runtime helpers remain external. The outer map
collector is 415 versus 416 and finish_grow is 380 versus 233 in this
build. Next test explicit allocator reallocation against that growth
callee. No claim of whole database or linked ELF identity.
