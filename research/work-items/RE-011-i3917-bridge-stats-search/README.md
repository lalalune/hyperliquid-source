# RE-011 · #3917 · Collection ownership on the Bridge2 stats paths

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Scope covers this packet and two existing entries in the bridge registry,
their evidence pins and regenerated catalogue. All addresses are ELF VAs.

## Static observations

The calls at `0x54b3e09` and `0x54c03d3` reach the separate 2,509-byte FDEs
at `0x5afedf0` and `0x5aff7c0`. Their first calls go to different functions
(`0x4de2a50` and `0x4de15e0`). Both later call `0x53758a0` at
`0x5afef73` and `0x5aff943`. The bridge2.rs line 477 attribution comes
from the Location decoded in RE-001-i3917-bridge-stats-twins-partial.

Within `0x53758a0..0x5375f9c`, calls at `0x5375972` and `0x5375b8e`
select the tree search. Calls at `0x53759e0` and `0x5375bf7` select the
deque search. The later call at `0x5375e86` reaches `0x5b75fb0`.
These are direct edges. No inference of unconditional execution is required.

| FDE | Compiled operation | Raw matches | Outside RELA | GOTPCREL fields |
|---|---|---:|---:|---:|
| 0x4d38b00..0x4d38c10 | BTreeMap search_tree | 268/272 | 268/268 | 1 |
| 0x57f96f0..0x57f9a1c | VecDeque binary_search_by | 797/812 | 792/792 | 5 |

## Interpretation and limits

Both are rust-alloc specializations. This removes 1,084 bytes from the
first-party numerator and replaces references to wave 1's placed operands.
The original packet is preserved. No new bytes enter coverage. The locked
deposit report probe supplies a representative ordering and layout. Its
source symbols identify the two Rust operations. Each unlinked object
section compares directly with the corresponding target FDE, independently
of matches at other addresses. All six zero placeholder fields have
addend -4 and resolve in the target to the memcmp GLOB_DAT at `0x64dfb50`.
No additional data or vtable references are claimed. Concrete key names,
runtime libc binding, the shared caller and both stats bodies remain open.
Neither the closure denominator nor the full component gates advance.

## Evidence

Change types: non-ui

Test results: From the repository root run
`python3 -B research/work-items/RE-011-i3917-bridge-stats-search/verify.py`.
This reuses the adjacent RE-011-i3917-bridge-deposit-report Cargo.lock,
probe.rs and build routine with Rust 1.95.0, offline, locked, two fresh
target and Cargo home directories. Run `cargo +1.95.0 test --offline --locked`
in that probe directory to test the layout and membership behavior.

Proof of change: records.json retains raw counts, symbols, field offsets,
edges and hashes. bodies.bin contains unplaced compiler output. The verifier
checks full FDE extents, rejects single-bit changes in every compiler byte,
omitted and redirected fields, and substitution of a different valid FDE
at each of the eleven calls. It checks for overlaps before and after the
registry change. The captured process was never executed.

Runtime logs: offline.log
