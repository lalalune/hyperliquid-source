# RE-010 #3914 — Reacquire an occupied tracker record

Component l1-shared, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base c4697423844be94ef7b0ad8870af19170ea8234a.

## Evidence

Change types: non-ui

Proof of change: src/node115-slice20-equal/tracker.rs previously needed
the selected record at image offset zero. tracker_record locates it and
retained_hit joins its inner lookup to the occupied return, retaining
absolute image offsets even for a leaf before the record.

Runtime logs: offline.log gives source and fixture hashes, rustc, Python
and Capstone versions, GNU readelf FDE records, instruction bytes at ELF
VAs (file offset VA minus 4096), then case index and Rust result offset
(zero for absent). From root run

    bash research/work-items/RE-001-node115-slice20-equal/tag95-occupied/check.sh

Only the independent Rust runs. Static operand projection starts with
the saved R12 at stack +0x100 and R12+24 at +0x108 (stores 0x5378356
and 0x5378322). Compare 0x5378541 against the two calls at 0x537891a
and 0x5378927 on occupied inputs. The first writes tag 1, node or null,
height or header, and index. The second returns node + 272*index or
the adjusted ring element. A nonempty tree node immediately selects
slot zero. Only empty internal nodes follow +0xbc0. The contiguous
ring loop repeatedly subtracts half the remaining size until one
remains, accumulating length minus one. Wrapped rings select physical
slot zero. Multiple unit keys are stress controls, not a reachability
claim. See foundation-map-wide for existing 0x4dca560 coverage.

Test results: 1646/1646 reads (all heads and lengths at capacities
1–16 and 14 tree paths), 1506/1506 occupied returns. Changing jb at
0x4dca59f to jbe reaches 0x4da592d on 120 exact-end cases. Rust also
checks inner queue hit and miss, backward tree pointer, bad node count,
bad base, invalid head and overflow. Duplicate optimized probes agree,
31 debug and release tests pass. No body byte comparison or new
registration. Initial main catalogue-check failed on stale README.md.

## Limits

Local equality and stable initialized storage are preconditions.
Image errors are defensive. No vacant insertion, allocator or unwind
model. No gate. Next follow the occupied inner value into the two
identifier update paths.
