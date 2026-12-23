# RE-006 orderbook-p03: spot trigger row builder 0x58ecac0 (partial, unequal extent)

Target: Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. ELF VAs, exclusive ends.

## What this packet adds

[RE-006-i3915-trigger-row](../RE-006-i3915-trigger-row/) (another fleet, MIT) recovered the source of the spot trigger
row builder 0x58ecac0..0x58ed0e1 (1,569 B, FDE-bounded) and compared it without registering a window. This packet
copies its `trigger.rs` and the `amount.rs` it links against byte for byte, rebuilds them with the same flags, reads the
post-LTO body of `trigger::normal`, and registers the comparison as window
`node115-fp-orderbook-p03-trigger-row-58ecac0` (comparison_mode `extent-mismatch`, component orderbook).
The source analysis (field offsets, trigger text, PURR/USDC default symbol, outcome-id keys, children collector,
kind name) is that packet's; see its README.

## Observations ([offline.log](offline.log))

* Target 1,569 B, frame 0xf8; build 1,568 B, frame 0xf8. 313 instructions each; 285 equal with registers masked,
  252 equal with operands exact. Two runs give the same body (SHA-256 23dd0023...).
* Calls resolved from #115 relocations: 0x3c087b0 (risk, outcome lookup) through GOT 0x64e5a60, alloc::fmt::format
  0x141e3a0, jemalloc malloc 0x6355830, 0x5a22ef0 (assets trigger text, registered), 0x5b83370 (children collector),
  0x4497070 (order-kind display name, through GOT 0x64e5a58), core panics, sdallocx.
* The remaining difference is register allocation and stack-slot roles: #115 keeps the pair index in r13 and the pair
  row in r12, the symbol length phi in rdi with capacity/pointer at rsp+0x18/0x10; the build swaps r12/r13 and the
  two slot pairs, and on the PURR/USDC path keeps the length in r12d (`mov r12d, 9`) instead of spilling the capacity
  before malloc. That accounts for the one-byte size difference.

## Negative results (offline.log, `record.py --variants`)

Nine one-line source variants were rebuilt; none closes the gap. PURR/USDC built as `to_string()`, `String::from(..)`
or `.into()`, an inline hint on `name`, and inlining `key` into the `name` call keep the same 1,568 B body
(285/313). A literal `String::from("PURR/USDC")` gives 1,565 B (281), `format!` for it 1,530 B (227), dropping the
`Coin` newtype 1,538 B (208). Removing the cold hint keeps 1,568 B and gives 289/313 masked, but RE-006-i3915-trigger-row
reports that it swaps two blocks out of #115 order, so the packet keeps the hinted source.

## Inference and unknowns

Inference: the row is the spot frontend/open-order row (coin, side, limit px, size, oid, timestamp, trigger condition,
trigger px, children, position flag, reduce-only, order type, orig size, tif 5, cloid); its callers 0x58ea606 and
0x58eeb50 are orderbook code, so the window is attributed to orderbook although owners.tsv leads it to assets from the
inlined l1/spot_meta.rs panic locations. Unknown: the source shape that gives #115's register assignment; the input type
beyond the projected fields; unwind (the FDE differs, see the source packet).

## Reproduce

```sh
d=research/work-items/RE-006-node115-orderbook-p03-trigger-row-58ecac0
(cd $d && sha256sum -c MANIFEST.sha256)
python3 $d/record.py --out "$TMPDIR/trw"
python3 $d/record.py --out "$TMPDIR/trw" --variants
python3 tools/run_tests.py --only tests/test_orderbook_p03_trigger_row_58ecac0_115.py
```
