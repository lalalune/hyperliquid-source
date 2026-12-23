# RE-001-i3925-p01-perp-px-check: perp price check 0x366c160 (NEAR MISS, partial)

Status: **partial**. One #115 function, 571 B, is rebuilt from source at the same length with the same
relocation offsets. 508 of 571 bytes are raw-equal; outside the 4-byte relocation fields exactly **2 bytes
differ** (offsets 103 and 107). It is registered as an offset-aligned comparison window, not as a match.

## Observations (from #115, see offline.log)
- 0x366c160..0x366c39b is a complete .eh_frame FDE. Callers: 0x366df10, 0x3dbda80, 0x3dcc920 (three call sites
  each); owners.tsv lists 0x3dbda80/0x3dcc920 as lead assets, and the window is filed under assets.
- It calls 0x3be28a0 (perp price lookup, perp_px here), then on the error path formats
  "Invalid {} price asset={} error={}" with "external perp" when the kind byte is 2, "oracle" otherwise,
  pushes the String into a Vec<String>, drops the error (0x36dae30) and returns None; Ok returns the price.
- The asset argument is shown through a 32-bit value: asset if asset <= 9999, asset + 100000 if
  asset <= 99_899_999, else u32::MAX (displayed via GOT 0x46f3b70).
- The error is a 0x70-byte Result whose Ok niche is the u16 tag 0x1a2; the error text comes from 0x46de430
  (action-wire error describer, called with false).

## Inferences
- Source shape: perp_px(ctx, asset, raw).inspect_err(|e| errors.push(format!(...))).ok() (harness/src/main.rs).
  The error type is a 418-variant repr(u16) stand-in; perp_px, describe and the error drop are stand-ins, so
  their bodies differ (census.json lists them as "function differs"); every relocation destination is checked.
- wire_asset (harness/asset) is compiled in its own crate. The std::hint::cold_path() on the +100000 arm is a
  **build device** that reproduces the node block placement (the +100000 block at the end); it is not a claim
  about the original source.

## The residual (unknown)
Node 115 tests cmp 0x270f,%r14; ja (icmp ugt 9999 reaching ISel with the small arm next). Every source form tried
gives either this layout with cmp 0x2710; jae (icmp ult 10000, inverted by block placement) or the right compare
with the other block order (560 B). No form tried gave both (forms listed in offline.log).

## Reproduce
    sh research/work-items/RE-001-i3925-p01-perp-px-check/rebuild.sh <target-dir>
rustc 1.95.0, thin LTO, codegen-units 16, jemalloc, CARGO_INCREMENTAL=0, offline with vendored patches.
packet.py --verify rechecks the saved body against node 115 and the one-bit controls without a build.
