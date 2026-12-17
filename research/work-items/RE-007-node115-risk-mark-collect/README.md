# RE-007: node 115 per-asset mark collection fold 0x24e5d00 and its rayon helper 0x29f9d30 (extent mismatch, partial)

Target: node 115 (a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301),
complete .eh_frame FDEs 0x24e5d00..0x24e5f87 (647 B) and 0x29f9d30..0x29fa058 (808 B), component risk.

Result: **partial, not a match.** The clean-room rebuild in
src/node115-risk-mark-collect compiles 0x24e5d00 to 636 B and 0x29f9d30 to 565 B. Both
windows are registered with comparison_mode extent-mismatch. That adds 1455 target bytes
(647 + 808) to the measured risk denominator as unmatched. It gives no aligned-byte credit.

## Observed in the target (calls.py, offline.log)

- One direct e8 call site in .text targets 0x24e5d00: 0x29f9d9f, inside the 808-byte FDE
  0x29f9d30. That caller next calls 0x229ba90, then 0x5bbd780, 0x2951bf0, 0x295a450 and 0x295cf20.
- GOT calls, resolved through R_X86_64_RELATIVE entries in .rela.dyn: 0x44d9060 (once per kept
  element, with an out-pointer in rdi), 0x59621c0 (on the Vec-full path), 0x1680cbf (twice, after
  each bounds check) and 0x635de30 (on the unwind path, with edx = 0). The function ends with a
  direct call to 0x63f0a50.
- The two bounds-panic locations are decoded from the target:
  l1/src/books.rs:14:16 and l1/src/clearinghouse/oracle/oracle.rs:438:18.

## Inferred, not observed

- The function is rayon 1.10 `Folder::consume_iter` (default method, iter/plumbing/mod.rs:173)
  for `FilterMapFolder<ListVecFolder<(u64, Mark)>, &F>` over `slice::Iter<u64>`. The caller is
  `bridge_producer_consumer::helper` with `Producer::fold_with` inlined, and 0x229ba90 is
  `ListVecFolder::complete`. This identification rests on the code's shape: a loop over a u64
  slice, a push of 24-byte elements, and the caller sequence.
- The closure skips assets that are in a `BTreeSet<u64>`. For index asset % 10000 it reads the
  288-byte book row and oracle word 0, then calls the pricing function (0x44d9060, another crate).
  It returns `Mark::Computed(px)` when pricing gives a quote and `Mark::Oracle(oracle_px)` when it
  does not. The upvar order is (skip, books, ctx, oracle, p), read from the capture offsets.
  0x1680cbf is panic_bounds_check, 0x59621c0 is RawVec grow_one, and 0x635de30 is jemalloc
  sdallocx (flags 0).
- All names and all layouts, including Book (288 B), the oracle row (96 B) and Quote, are inferred.
- Open: the crate pins rayon 1.10.0 and rayon-core 1.12.1, but that version is assumed. The target
  holds no rayon version string. The registered window node115-w3-thinlto-vendored-crates-229ba90
  labels 0x229ba90 as rayon 1.12.0.

## Build profile (boundary.py, offline.log)

At codegen-units = 16, with lto = false or thin, the build inlines consume_iter into an
outlined fold_with, which is the wrong boundary. At codegen-units = 256, helper calls consume_iter,
and consume_iter is a separate 636-byte function, as in the target. Inferred: in the much larger
node crate, the rayon filter_map and slice instances stay in different codegen units. The
packet uses lto = false and codegen-units = 256. The Cargo.toml comments give the reasons.

## How the rebuild differs (shape.py, verify.py --report)

The first 13 bytes (6 instructions) are identical. The build has 161 instructions; the target has 165.
Differences that can be seen in the listings:
- The build merges the two bounds-panic calls into one call site, with the location in a stack slot.
  The target keeps two call sites that share one ud2 (inferred: they unwind to different pads).
- The build moves the f64 quote price as an integer. The target copies it through xmm0.
- The build calls RawVec grow_one directly. The target calls it through the GOT.
- The frames differ in size (0x68 against 0x58 bytes). Register allocation differs from instruction 7 on.

The helper 0x29f9d30 (shape.py): the first 17 bytes (7 instructions) are identical. The build has 132
instructions and 5 direct calls; the target has 192 and 8 (two are call rbx; calls.py lists the six rel32 ones). Inferred (scratch
inspection, not logged): the build keeps rayon_core::registry::in_worker out of line and calls it,
while the target inlines it into the helper. That would explain the larger body and the calls to
0x5bbd780, 0x2951bf0, 0x295a450 and 0x295cf20. None of the four profiles logged by boundary.py
gives a helper close to 808 B (533 to 565 B).

## Reproduce

    python3 research/work-items/RE-007-node115-risk-mark-collect/verify.py --rebuild --report
    python3 research/work-items/RE-007-node115-risk-mark-collect/shape.py
    python3 research/work-items/RE-007-node115-risk-mark-collect/calls.py
    python3 research/work-items/RE-007-node115-risk-mark-collect/boundary.py
    python3 -m pytest -q tests/test_risk_mark_collect_115.py

offline.log records the exact commands and their outputs. No captured binary was executed.
