# RE-007 #3916: unwind records of the risk windows that have no registered .eh_frame record

- Component: risk (issue #3916). The identity gate stays false. MIT.
- Target: Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
  a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. The binary is parsed, never run.
- Question: the identity gate needs each function's unwind record (.eh_frame FDE, CIE, personality,
  .gcc_except_table entry) as well as its code. [unwind_gap.tsv](../RE-007-node115-risk-function-inventory/unwind_gap.tsv)
  lists 466 relocation-qualified first-party risk windows with no registered .eh_frame data window (RE-002 #11364).
  Which of them does a rebuild from their own evidence packet give the #115 record for?
- Claim status: observation from rebuilt objects. No window, data window, gate or denominator changes.

## Method

Copied from [RE-005-node115-serialization-unwind-records](../RE-005-node115-serialization-unwind-records/README.md);
only the scope and the packet list differ.

1. [packets.txt](packets.txt) has one line per evidence packet of the 466 windows that has a build script (146 of 161;
   script chosen in the order verify.py, rebuild.py, replay.py, build.sh, run.sh). [collect.py](collect.py) runs each
   under [hook.py](hook.py), which saves every relocatable ELF object the script reads (for a shell script, the .o
   files it writes under work/). 76 lines captured objects, 70 none (placement-only packets, packets that
   compare stored bodies, and build.sh packets whose objects stay elsewhere).
2. [unwind.py](unwind.py) takes every window of the scope and every captured function of the same size whose code
   equals the #115 body outside relocation fields (same_code and relaxed of tools/unwind_compare_115.py). The
   candidate record is compared with the #115 record by that tool's differences() and cause(). A window is
   equal when any candidate is equal, else padding when one differs only by the DW_CFA_nop bytes of the last FDE
   of an object, else it takes the first candidate's result; no-candidate when no captured function has its code.
   A window matched by code from another packet's object (exact copies) counts like any other candidate.
3. unwind.py --write stores the chosen compiled record of each window in [records.json](records.json) and one row
   per window in [results.tsv](results.tsv). unwind.py --check needs no compiler: it re-compares records.json with
   the node and requires results.tsv to follow. A one-bit change to a #115 call frame program must be detected.

## Result (main 0cb9ddfdd0, [offline.log](offline.log))

| Result | Windows | Code bytes |
|---|---:|---:|
| equal | 238 | 276,368 |
| padding (end-of-object DW_CFA_nop only) | 14 | 12,501 |
| cfa-and-table | 1 | 360 |
| no-candidate | 213 | 249,187 |
| total | 466 | 538,416 |

- The cfa-and-table row is 0x447f950 (360 B, Prices::add_samples, RE-007-node115-risk-average-samples): its code
  matches outside relocation fields but the rebuilt call frame program and exception table differ. Unresolved.
- Padding rows need the same gate decision as in RE-005 (is end-of-object padding equal?), or a rebuild that
  places the function elsewhere in its object.
- no-candidate rows come mostly from packets whose scripts captured no objects. They need a second script line
  (for example build.sh of RE-007-alt-serde-visitor-links) or a rebuild of the packet crate.

Reproduce: python3 -B research/work-items/RE-007-i3916-risk-unwind-records/unwind.py --check (seconds).
Full rebuild: collect.py OUTDIR (about 2 hours on 16 vCPU), then unwind.py --write OUTDIR/*.
