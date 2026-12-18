# RE-001 #3906 · Priority index insertion at 0x4dbe910

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison with reference 776eea9875. One complete FDE qualifies.
The caller belongs to orderbook. The callee is a specialization of
the shared L1Map insertion, assigned to foundation in
RE-001-node115-fde-component-ownership/location-functions.tsv and
listed as a lead in RE-001-node115-function-owners/double-claims.tsv.
Count it once. No helper, caller, twin or gate credit.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3, Capstone
5.0.7, pyelftools 0.33 and rustc 1.95.0 run

```sh
p=research/work-items/RE-001-node115-l1map-priority-insert
mkdir -p work
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/census.py"
python3 -B "$p/register.py"
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

Initial capture used `python3 -Bu "$p/census.py" --write >"$p/offline.log" 2>&1`,
then `python3 -B "$p/register.py" --write` and `make catalogue`. The log
records flags, inputs, raw instructions at operand sites, controls and
unwind comparisons. Only the independent model tests execute. No
captured execution, Cargo dependencies or network access required.

## Observations

ELF VA [0x4dbe910, 0x4dbedcf), file [0x4dbd910, 0x4dbddcf), FDE
0x12f8084. Direct calls at 0x5911a67 and 0x5911d07 decode from FDE starts
0x5911890 and 0x5911b30 respectively. The earlier
RE-006-i3915-orderbook-rebuild-priority-insert-body packet establishes
the priority index interpretation and preserves the 1,231-byte candidate.
Its extent mismatch remains unchanged.

The target compares length with 32 at +0x3d. On the small path
0x4dbeab0 calls 0x57fa600. Only a miss at length at least 64 invokes
0x5167840 for conversion. The hit checks the logical index at +0x2be,
wraps at capacity, scales the physical index by 24 and exchanges the
word at row+16. At +0x3a2 the tree path compares the stored dword at
key+8 to the incoming dword, then at +0x3a8 compares the incoming
unsigned word to the stored word at key+0 on ties. Insertion calls
0x57ef760 on the ring and 0x51edf20 on the tree.

The hit failure edge at +0x2c1 reaches 0x4dbed72 and loads 0x649cbf0.
The vacant result check at +0x433 reaches 0x4dbed59 and loads 0x649cc08.
Both use the 20-byte literal at 0x9171a2 and slot 0x64df770. Their
Location records differ. The first resolves to `base/src/l1_map/entry.rs`
line 60 column 13 and the second to line 64 column 17.

## Implementation and comparison

The MIT model adapts the l1map-payload-inserts entry subset and
uses the occupied read pattern from the foundation-l1map-exchange work.
A copy through shared access before a mutable assignment preserves
the two checked sites. A single mutable replace collapses them and
produces 1,190 bytes. The key witness orders a descending u32 before
an ascending u64. Rust reorders these in memory. The nominal types
and exact source expression remain inferences.

Two independent ThinLTO builds with 16 codegen units, inline threshold
275 and import limit 100 yield identical comparison records and text.
bodies.bin holds the unmodified object function. Raw agreement is
1,158/1,215. All 1,151 bytes outside 16 four-byte PC32, PLT32 and
GOTPCREL fields agree. census.json pins each field and destination.
The replay verifies relocation types, decoded destinations, referenced
data, dynamic bindings and instruction boundaries. CFI agrees allowing
pointer relocation and trailing alignment nops. All 36 LSDA bytes agree.
Short and extended targets and a bit flip at every byte are rejected.
Three tests cover offsets, extreme unsigned priorities, identifier ties,
a wrapped hit at 64, promotion on the next miss and demotion at 31
versus 32.

## Remaining gaps

Fourteen supporting helpers qualify, including tree recursion and
both ring moves and search. In this build dying_next at 0x51da3a0
is 958/938 bytes, bulk_push at 0x4cba080 is 2,218/1,738 and grow_one
at 0x43bbf00 is 169/100. Through slot 0x64eb6d8, quicksort at
0x4e9dd50 has the right length of 1,411 with 144 differing non-field
bytes starting at +200. See quicksort_gap. Next compare these four
against the registered dependency builds to identify the inlining
and layout differences. No vtable call was observed in the root.
Allocator, panic and unwind runtime equivalence, caller semantics,
final link layout and whole-node identity remain open.
