# RE-004 · Fees data objects: four panic Locations at workspace paths (partial)

- Issue #3913 (fees). Target: Linux x86-64 `artifacts/node/115/hl-node` #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The node is only read.
- Status: partial data closure. 4 panic Locations now equal a build: 0x6468b98, 0x6483fe0, 0x6492e68 and 0x6493948.
  `l1/src/qtys/impl_ntl.rs:682:1` copy 0x64aa3c8 stays open. No window is registered or changed, and no gate is requested.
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

## Open-order cap Locations

The open-order caps 0x2a82220, 0x5495210 and 0x5495680 and the rate budget 0x2b91990 are compiled from
`src/node115-fees/src/open_order_cap.rs` ([RE-004-node115-open-order-cap](../../RE-004-node115-open-order-cap/README.md)). Their
overflow reports take a `#[track_caller]` Location. In #115 these are (checked by `check.py`):

| Location | File:line:col | Reached from |
| --- | --- | --- |
| 0x6483fe0 | `l1/src/raw_vlm.rs:17:21` | 0x2a82220, 0x5495210, 0x5495680 (spot raw lane) |
| 0x6492e68 | `l1/src/scaled_vlm.rs:16:21` | the same three, and 0x2b91990 (scaled lane) |
| 0x6493948 | `l1/src/qtys/impl_ntl.rs:682:1` | the same four (perp notional additions) |

[split_cap.py](split_cap.py) moves the three `add(...)` call sites of that source unchanged into `#[inline(always)]`
wrappers in files with those names, at those lines and columns, and compiles it with the same flags as the cap packet
(`--emit=obj`, opt-level 3, overflow checks). In RE-002 `compare.py` (the `cap` rows of [results.json](results.json)):

| Build | 0x6483fe0 0x6492e68 0x6493948 | 0x2a82220 0x5495210 0x5495680 0x2b91990 |
| --- | --- | --- |
| cap (split source) | equal | callee differs only: every data reference is equal |
| cap-original (control, the source as it is) | not reached by a paired function | different (Locations name `src/node115-fees/src/open_order_cap.rs`) |

The Once Locations 0x648c4c0 and 0x6476b48 (rust std `once.rs`) are equal in both builds.

- Inference: the node source has these additions in `l1/src/raw_vlm.rs`, `l1/src/scaled_vlm.rs` and a macro in
  `l1/src/qtys/impl_ntl.rs` (column 1). The wrapper names are ours.
- Not claimed: `l1/src/fees/compute.rs:45:42` (0x6493610, referenced by 0x46a6860, a near miss whose landing-pad tail
  differs) and the impl_ntl copy 0x64aa3c8, which the volume folds 0x543dc50, 0x543e100, 0x56195a0 and 0x561dba0 reference.

## Reproduce

    python3 -B research/work-items/RE-004-node115-fees-data-objects/locations/build_compare.py   (rustc 1.95.0; rewrites results.json)
    python3 -B research/work-items/RE-004-node115-fees-data-objects/locations/check.py           (offline, no build)
    python3 tools/run_tests.py --only tests/test_fees_locations_115.py

[offline.log](offline.log) holds these runs.
