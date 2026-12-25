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

## Second collection pass (2026-12-24)

The first pass left 213 windows without a candidate. Three more lists were run with the same collect.py, which now
takes script arguments (the word OUT is a fresh build directory whose ELF objects are kept, then the directory is
deleted) and --list FILE; hook.py also keeps the objects left in a TemporaryDirectory or mkdtemp directory just
before it is removed.

- [packets-more.txt](packets-more.txt): 29 lines, build.sh OUT of packets whose readers or writers build with cargo
  (elf-rmp message and action readers, elf-json struct readers, json field writers, config-median readers, owned tree-map
  readers, p15 oracle writers, serde-family-b, the 14 state-sequence and 5 state-sequence-b builds of their READMEs).
- [packets-more2.txt](packets-more2.txt): 53 lines, the Python lines of packets.txt that captured no object, the packets
  of the bodies that the exact-copy windows copy, and scripts given their compiling flags (--double-build, --verify).
- [packets-more3.txt](packets-more3.txt): RE-007-alt-serde-visitor-links build.sh (rerun after cargo fetch --locked of its
  12 harnesses; the registry here lacked rmp 0.8.15) and RE-007-node115-risk-average-samples after its stand-in change.
- Not built: RE-002-node115-serde-family-b build.sh sets the target linker to true, and with --target equal to the host
  cargo also uses it for build scripts, so it fails here (rc 101). Python scripts that only compare stored bodies
  give no object either way.

## Result (main c6e07862d1, [offline.log](offline.log))

| Result | Windows | Code bytes |
|---|---:|---:|
| equal | 363 | 454,546 |
| padding (end-of-object DW_CFA_nop only) | 19 | 15,639 |
| no-candidate | 84 | 68,231 |
| total | 466 | 538,416 |

First pass for comparison: equal 238 (276,368 B), padding 14, cfa-and-table 1, no-candidate 213.

- 0x447f950 (Prices::add_samples, 360 B) was cfa-and-table: the stand-ins for its callees entry and update were
  inferred nounwind. With stand-ins that may panic (RE-007-node115-risk-average-samples) its exception table equals
  the node table and only end-of-object padding differs, so it is now a padding row.
- Padding rows need the same gate decision as in RE-005 (is end-of-object padding equal?), or a rebuild that
  places the function elsewhere in its object.
- The 84 no-candidate rows come from packets without a compiling script here (consolidation waves, market-id lookups,
  placement-only relocation waves, scripts that fail in this checkout) and two exact-copy rows.
- Observation only: no window, data window, gate or denominator changes. A window is equal when some captured function
  with the same code outside relocation fields has the node record; the object may come from another packet.

Reproduce: python3 -B research/work-items/RE-007-i3916-risk-unwind-records/unwind.py --check (seconds).
Full rebuild: collect.py OUTDIR (about 2 hours on 16 vCPU), collect.py OUTDIR2 --list packets-more.txt (and more2,
more3, about 40 minutes together), then unwind.py --write OUTDIR/* OUTDIR2/* ....
