# RE-001 node #115: six driftsort_main functions of rust-core part 6, three row layouts (#11390)

Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis and compilation only; neither the node nor a probe binary is executed.

## Result

Six complete `.eh_frame` functions of #115 from the rust-core-p06 part list, 1,598 bytes, 1,392 of them raw-equal, equal
the post-ThinLTO body of `core::slice::sort::stable::driftsort_main::<T, F>` (rustc 1.95.0, opt-level 3, overflow checks,
thin LTO) outside the recorded relocation fields. Each probe holds one `BTreeMap::from_iter` over one row type, which sorts
its rows by key before the bulk build. Two builds of each probe give the same body (`verify.py --build`, offline.log).

| #115 function | Bytes | Raw equal | Probe | Codegen units | Rows |
| --- | ---: | ---: | --- | ---: | --- |
| 0x36fa480 | 268 | 241 | `probe/s16.rs` | 8 | 16 bytes, align 4, no drop glue |
| 0x36ea6f0, 0x3701050 | 239 each | 213, 212 | `probe/s56.rs` | 8 | 56 bytes, align 4, no drop glue |
| 0x36f55a0, 0x4f406a0, 0x4f407c0 | 284 each | 242 each | `probe/s88.rs` | 4 | 88 bytes, align 8, not `Freeze`, with drop glue |

## What is and is not shown

* Observed: the row size and alignment are read from the constants (`8_000_000 / size` as 0x7a120, 0x22e09 and 0x1631d,
  the `imul` by the size, and the alignment passed to the allocation-error path). The 88-byte instance has no stack-scratch
  path (4096 / 88 is below the 48-row minimum), uses the 16-row small-sort threshold (`len < 0x21` for the eager sort), and
  calls an out-of-line `Vec<T>` element drop on its scratch buffer.
* Inference: the 16-row threshold is the one the standard library gives rows that are not `Freeze`, so the 88-byte rows
  contain an `UnsafeCell`; the probe uses `(u64, (OnceLock<String>, [u64; 6]))`. The other probes use plain arrays. These
  are layout stand-ins: the node row types are not identified.
* No direct call reaches any of the six; each address appears once more in the file as an 8-byte value (`references` in
  census.json, file offsets 0x145ab0 to 0x152098), consistent with a GOT slot filled by a relative relocation.
* The callees (the `drift::sort` of each instance and the allocator imports) are not claimed.
* Build device: the body depends on the codegen-unit split. The 16- and 56-byte rows match with 8 units and only when each
  probe has one row type; the 88-byte rows only with 4 units. offline.log lists the scratch settings that did not match.
* The windows are tagged `foundation` / `rust-core` (standard-library generic code), not first-party credit.

## Check

`python3 verify.py` rechecks bodies.bin against #115 (target digests, FDE ends, masked compare, the 8-byte references, three
corrupted controls per window, shard equality). `--build` compiles each probe twice and requires the committed census.
Test: `python3 tools/run_tests.py --only tests/test_rust_core_p06_driftsort_main_115.py`.
