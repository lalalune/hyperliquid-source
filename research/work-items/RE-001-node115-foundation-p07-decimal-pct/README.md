# RE-001-node115-foundation-p07-decimal-pct: ApproveBuilderFee maxFeeRate reader 0x421e240

Status: 1 window, 0x421e240..0x421e4dd (669 B, 651 raw-equal), relocation-qualified against a compiled body. Component
action-dispatch (behaviour model `src/action-dispatch/src/accounts.rs` builder_fee; GOT slot 0x64e50c8 is used by 12 call
sites in the approve_builder_fee dispatch handlers). Found on the foundation-p07 part list (address proximity only).

## Observations (from #115)
- The function takes a `&str`, rejects it with error tag 0x13b unless it ends in a percent sign, calls the shared
  string-to-Decimal parser through the GOT (0x43099f0, Ok tag 0x1a2), multiplies by a Decimal 1000 built from two immediate
  stores (lo 0, mid/hi 0x3e8), calls Decimal::fract, checks the result is zero, converts to u64 inline and requires the value to be
  below i64::MAX. Every inner failure builds error tag 0xac, drops it (0x42320d0, drop of the shared 112-byte Error enum) and returns 0x13b.
- Frame is 0x118 bytes.

## Source shape (inference, proved by the compare)
`harness/src/main.rs`, functions `usea::builder_fee` and `scale`. The decisive detail is the checked_mul unwrap:
`match d.checked_mul(Decimal::new(1000, 0)) { Some(m) => m, None => return Err(E172) }`. The earlier
`.ok_or_else(|| E172)?` form gives the same instructions with a 0x148 frame: its Result and ControlFlow temporaries
survive as two 18-byte and one 16-byte stack objects whose uses LLVM removes after stack layout. Removing exactly those three
allocas from the harness IR gave the 0x118 frame first; the source variant sweep then found the match form (offline.log).

## Stand-ins (not claims about #115 code)
- `errm::Error`: layout-equivalent model of the shared 418-variant, 112-byte, align-16 Error enum (from the RE-005 /
  RE-001-i3925-vaults-error-drop model). Only tags 0x13b, 0xac and 0x1a2 matter here.
- `errm::parse_decimal`: stand-in for 0x43099f0 (body not modelled). Its relocation and the Error drop are declared
  `stand_in_callees`; pack.py accepts a differing callee body only for those, and only when the #115 destination starts an FDE.
- d1/d2/d3 in main.rs are build devices (more users of drop_in_place::<Error> in the unit), not node code.
- Decimal comes from the vendored rust_decimal 1.36.0 with default features off.

## Reproduce
`bash build.sh $TMPDIR/out` then `python3 research/work-items/RE-001-node115-foundation-p07-decimal-pct/pack.py $TMPDIR/out`
from the repository root (writes windows.json, bodies.*, the shard and the registry pins). Test:
`python3 tools/run_tests.py --only tests/test_foundation_p07_builder_fee_reader_115.py`. Negative controls:
`bash research/work-items/RE-001-node115-foundation-p07-decimal-pct/variants/run.sh` (v1..v6; only v2 has zero differing
lines). All commands and outputs are in offline.log. The captured binary was never executed.

## Unknowns
- The real names of the parse helper and the Error enum; whether the 1000 scale is a named constant.
