# RE-004 · Fees data objects: panic Location l1/src/fees/fees.rs:259:57 (partial)

- Issue #3913 (fees). Target: Linux x86-64 `artifacts/node/115/hl-node` #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The node is only read.
- Status: partial data closure. 1 of the 4 fees panic Locations equals a build. No window is registered or changed,
  and no gate is requested.
- Parent packet: [RE-004-node115-fees-data-objects](../README.md), which listed the four Locations as "not compared".

## Observations (checked by `check.py` against the node)

- 0x6468b98 is `core::panic::Location { file: "l1/src/fees/fees.rs", line: 259, col: 57 }`. The only reference is
  `lea rdx` at 0x36e1b10+0x5a, the argument of `panic_bounds_check(1, 1, loc)`.
- 0x36e1b10 (113 B, the registered window `FeeSchedule::is_monotonically_non_increasing`) takes a pointer to a
  `Windows<f64>` {ptr, len, size}. It returns false on an exhausted iterator, continues while `w[1] <= w[0]` or the compare is
  unordered (`jbe`), and returns true at the first `w[1] > w[0]`. Inference: `Iterator::any` with `|w| w[1] > w[0]`. The
  one caller (`0x36a283a`) stores size 2 and negates the result (`test al,al; jne` to the failure path), so the source
  reads `!v.windows(2).any(|w| w[1] > w[0])`. The same caller inlines at least four other `windows(2)` scans (0x36a2780..0x36a2817), which have no Location.

## Result

`build_compare.py` builds [harness/l1/src/fees/fees.rs](harness/l1/src/fees/fees.rs) from `harness/`, so that rustc
records the relative path `l1/src/fees/fees.rs`. The `w[1]` index sits at line 259, column 57. As a control it builds the
same file with one more space (column 58). Both use rustc 1.95.0, opt-level 3, overflow checks and ThinLTO. It then runs the
unchanged RE-002 `compare.py` over all objects of each build. [results.json](results.json):

| Build | 0x6468b98 | 0x36e1b10 |
| --- | --- | --- |
| exact (column 57) | equal | equal (105 B raw-equal, the rest relocation fields) |
| shifted (column 58, control) | not reached by a paired function | different (the referenced Location differs) |

- Build device: `increases()` is an `#[inline(never)]` wrapper around `it.any(...)` over `&mut Windows<f64>`. A plain
  `windows(2).any(...)` is inlined into the caller in our build (and then carries no Location). Why the node keeps this
  one instance out of line is not known.
- Not claimed: the other three Locations (`l1/src/raw_vlm.rs:17:21`, `l1/src/fees/compute.rs:45:42`,
  `l1/src/qtys/impl_ntl.rs:682:1`). They are referenced from larger windows (0x46a6860 and the volume folds) that have no
  compiled source at those paths yet.

## Reproduce

    python3 -B research/work-items/RE-004-node115-fees-data-objects/locations/build_compare.py   (rustc 1.95.0; rewrites results.json)
    python3 -B research/work-items/RE-004-node115-fees-data-objects/locations/check.py           (offline, no build)
    python3 tools/run_tests.py --only tests/test_fees_locations_115.py

[offline.log](offline.log) holds these runs.
