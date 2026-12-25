# RE-004 · Fees data objects: Debug vtables of ValidateCrossSupportAddArgs (partial)

- Issue #3913 (fees). Target: Linux x86-64 `artifacts/node/115/hl-node` #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The node is only read.
- Status: partial data closure. No window is registered or changed. No gate is requested.

## Question

[RE-002-node115-data-objects](../RE-002-node115-data-objects/README.md) gives every data object an owner and says whether a build
has it. Fees owns 28,216 exclusive bytes, 26,391 of them equal. Thirteen fees-reached objects with 0 equal bytes are reached only
by compared fees windows, so no uncompared function explains them:

| Object | Kind | Content (decoded by `check.py`) | Reached from |
| --- | --- | --- | --- |
| 0x64503a0 | vtable | size 20, align 1, `0x4301aa0` | 0x2d48450, 0x2d48b00 (OrderBuilderInfo / SubBuilderOrderAction Debug) |
| 0x64526c0, 0x6452ba8, 0x6452bc8 | vtables | size 8, align 8, `0x2c7c7e0` / `0x2e21fb0` / `0x22f4a30` | 0x2d48b00, 0x2d48450 |
| 0x6468e00, 0x64690b0, 0x646a1c0, 0x646a1e0 | vtables | size 8, align 8, `0x46dc810` / `0x3d81880` / `0x1688450` / `0x3713980` | 0x36ccc20 (`<&ValidateCrossSupportAddArgs as Debug>::fmt`) |
| 0x6468b98 | panic location | `l1/src/fees/fees.rs:259:57` | 0x36e1b10 |
| 0x6483fe0 | panic location | `l1/src/raw_vlm.rs:17:21` | 0x2a82220, 0x2a8ae60, 0x543dc50, 0x543e100, 0x5495210, 0x5495680, 0x5569580, 0x5569c10, 0x56195a0, 0x561dba0 |
| 0x6493610 | panic location | `l1/src/fees/compute.rs:45:42` | 0x46a6860 |
| 0x64aa3c8 | panic location | `l1/src/qtys/impl_ntl.rs:682:1` | 0x543dc50, 0x543e100, 0x56195a0, 0x561dba0 |
| 0x929d7c | 20 bytes `0xfe` | an address constant | 0x54c6a10, 0x54c6c90 |

Every method named in a vtable has a registered window (`check.py` asserts it). The referencing sites were found by scanning
RIP-relative `lea` operands in `.text` and mapping them to FDEs; all referencing functions are registered fees windows.

## Observation: field types of ValidateCrossSupportAddArgs

The census harness [RE-001-node115-first-party-debug-wave1-census](../RE-001-node115-first-party-debug-wave1-census/README.md)
matched the code of 0x36ccc20 (518 of 590 bytes raw-equal, 0 differences outside relocations) with opaque `u64` stand-ins, so its
vtables name the stand-ins' `fmt`. The node's vtables give the real field types (inference from the method bodies):

- `vip_add_rates`, `mm_add_rates`, `cross_rates`: method 0x3d81880 dereferences once and reads pointer and length at +8 and
  +0x10, then calls `DebugList::entry` with element vtable 0x6482140 (`<&f64 as Debug>`, 0x46dc810): `&Vec<f64>`.
- `add`, `cross`, `referral_discount`, `max_keep`: 0x1688450, `<f64 as Debug>::fmt`: `f64`.
- `max_stake_discount`: 0x3713980, `Discount::fmt` (as in the census harness).
- `referrer_keep`: the last field is passed as `&&field`, so its vtable is `<&F as Debug>`; 0x46dc810 is `<&f64 as Debug>`,
  so `F = f64`. A build with `&f64` here moved the field to +0x18 (next to the other references) and stopped pairing; the node
  keeps fields 2..9 at +0x8..+0x40 in name order (`check.py` reads these offsets from 0x36ccc20), which plain `f64` gives.

## Result

[harness/main.rs](harness/main.rs) is the census source with only these types changed. `build_compare.py` builds it with the census
flags (rustc 1.95.0, opt-level 3, overflow checks, ThinLTO, save-temps) plus an explicit `-C codegen-units=16` and runs RE-002's unchanged `compare.py` over all objects of
the build, then does the same for the unmodified census source as a control. [results.json](results.json):

| Object | Corrected types | Census source (control) |
| --- | --- | --- |
| 0x6468e00 | equal | callee differs |
| 0x646a1c0 | equal | callee differs |
| 0x646a1e0 | equal | callee differs |
| 0x6407988 (shared by 8 owners) | equal | equal |
| 0x64690b0 | equal | callee differs |

- Four fees-only vtables (128 bytes) now equal a build, and 0x36ccc20 now pairs as `equal` (518 raw-equal bytes, all its data equal).
- 0x64690b0 needs the explicit `-C codegen-units=16` (what cargo always passes). Without it (the first version of this packet)
  rustc 1.95.0 inlines `DebugList::entry` and the float formatting into `<&Vec<f64> as Debug>::fmt` (1,052 B); with it the
  function is 205 B and calls `entry` through the GOT, as the node's 0x3d81880 does. Control commands and sizes are in
  [offline.log](offline.log). Why the implicit default (also 16 units) differs is not established.
- Panic locations 0x6468b98 (`l1/src/fees/fees.rs:259:57`), 0x6483fe0 (`l1/src/raw_vlm.rs:17:21`) and 0x64aa3c8
  (`l1/src/qtys/impl_ntl.rs:682:1`), and the shared 0x6492e68, 0x6493948 and 0x6493b30, equal a build in the sub-packet
  [locations](locations/README.md).
- Not compared: 0x6493610 (`l1/src/fees/compute.rs:45:42`) and 0x929d7c (literal
  address constant of the 0xfe..fe account). The four vtables of 0x2d48450 and 0x2d48b00 are in the sub-packet
  [builders](builders/README.md): 0x64503a0, 0x6452ba8 and 0x64526c0 equal a two-crate build, and with the same explicit unit count 0x6452bc8 equals too.
- All 87 fees-exclusive objects without equal bytes in RE-002 (1,825 B) are checked against the builds of the compared fees
  windows in the sub-packet [census](census/README.md): 83 (1,715 B) equal a build, including 0x929d7c (daily-fee-sweep crate);
  open there were 0x6493610 and its path text, 0x6452bc8 and 0x64690b0; the last two now equal (above).
- RE-002's own tables are not regenerated here; its next run picks this up only if this harness is added to its harnesses.txt.

## Reproduce

    python3 -B research/work-items/RE-004-node115-fees-data-objects/build_compare.py   (rustc 1.95.0; rewrites results.json)
    python3 -B research/work-items/RE-004-node115-fees-data-objects/check.py           (offline, no build)
    python3 tools/run_tests.py --only tests/test_fees_data_objects_115.py

[offline.log](offline.log) holds these runs.
