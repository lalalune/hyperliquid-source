# RE-008 #3926 · Vote key vector growth

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 17fcc1ce62ad7e14228646201b0d71a0e667e2f2. Consensus caller,
rust-alloc dependency. MIT harness, Rust sysroot MIT OR Apache-2.0.

## Reproduce

From repository root with work/ present on Linux x86-64

```sh
d=research/work-items/RE-008-node115-checked-selected-fold/vote-growth
python3 "$d/replay.py" >work/growth.log
diff -u "$d/offline.log" work/growth.log
```

The vote-collector preparation and vote-cleanup build use rustc 1.95.0,
-O, checked arithmetic, five CGUs, PIC and ThinLTO import limit 70.
Only top.rs changes in this build. Staticlib only, no allocator linkage.
Python 3.12.3 and binutils 2.42. No captured execution.

## Evidence

Change types: non-ui

Proof of change: vote-collector recorded 399 versus 233 bytes with default
reallocation. Explicit realloc using the requested size, separate alignment
bounds and trailing_zeros gives the following complete FDE comparisons.
A trial with min and ilog2 gave 284 bytes. The model assumes valid Layout
and GlobalAlloc realloc preconditions.

| ELF VA | raw equal | outside fields | resolved |
|---|---:|---:|---:|
| 0x3dd4ec0 |785|784|816/816|
| 0x43bd910 |130|130|142/142|
| 0x43bd550 |217|217|233/233|

At 0x3dd514d the vote key collector calls reserve for stride 20,
alignment 1. At 0x43bd96f reserve calls finish_grow. Multiplication
overflow or size above 2^63 minus alignment exits before allocation.
At 0x43bd597 nonzero old capacity selects reallocation. For these
keys the flags are zero and the call at 0x43bd5cb uses 0x64df588.
Fresh nonzero allocation uses 0x64df480. Nonzero flags instead select
0x64df580 and 0x64df590 respectively. These generic paths are present
in the helper without implying all occur for address keys.

Runtime logs: [offline.log](offline.log) retains both byte streams,
input hashes, FDEs and RELATIVE addends. Text file offsets subtract
4096. Resolve only the 15 recorded four-byte fields to destination
minus field VA minus four. No masks after placement.

Test results: two identical combined objects, 1191 resolved bytes,
entry and field flips rejected, four wrong slot choices rejected,
five host tests passed. Target digest checked before and after.

## Limits

Refine node115-w20-unattributed-b-43bd550 with the reserve caller
and slot bindings. No new registration or gate. Backend names are
model assignments, allocator internals and unwind identity remain open.
Next follow the collector's driftsort call through 0x64e9420.
