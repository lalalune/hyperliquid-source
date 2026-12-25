RE-012 node 115 saturating percent map over a pair of U256 values, wave 32
==========================================================================

Target: Linux x86-64 node 115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis only: the captured binary is read as data.

**Result:** a core array map instance compiled from model/ equals the complete node 115 FDE 0x4f360f0..0x4f3632b
(571 bytes) outside its relocation fields: 555 of the 571 bytes lie outside those fields and none differ. Its one
external destination, the multiply helper 0x15511c0, pairs with the model's overflowing_mul; the LSDA call-site
tables are equal. The body is equal at 4, 5, 6, 8 and 16 codegen units and differs at 1 to 3; unwind_compare_115.py
reports "padding": range, CIE, personality, LSDA and types equal, the CFA program differs only by the trailing
DW_CFA_nop padding of the linked model (offline.log). The relocation fields are zeroed in the
compiled body and never filled from the target.

| address | bytes | role | component |
| --- | ---: | --- | --- |
| 0x4f360f0 | 571 | core::array::<impl [U256; 2]>::try_map for `x.map(\|v\| 100 * v saturating)` | assets (dependency rust-core) |

Observations (from the target bytes)
------------------------------------
- Argument RSI points to two 32-byte values; the result (two 32-byte values) is written through RDI and returned.
- Per element: the element is copied twice, the value 100 is built as four limbs [100, 0, 0, 0] and copied, and
  0x15511c0 is called with (result, &100, &element). When the overflow byte at result +0x20 is set, 0x15511c0 is called
  again with the original copies; a second overflow gives all ones (pcmpeqd), otherwise the second product is used.
  This is the saturating pattern RE-010-node115-evm-action-product describes for 0x29b07e0 and 0x4f0dfb0.
- Callers (direct E8 calls, whole .text scanned): 0x5600254 in 0x55ffc90 and 0x56010c4 in 0x5600b00, two
  3,689-byte functions. 0x55ffc90 loads the panic Locations at 0x64aa398 (l1/src/qtys/mod.rs line 835) and 0x6487478
  (l1/src/qtys/impl_wei.rs line 6); scan.py decodes both.
- The first 40 bytes of the body occur once in the file (scan.py), so there is no copy to register with it.

Ownership
---------
l1/src/qtys code is registered under assets: 17 assets windows cite it, among them 0x564c830 (l1/qtys 256-bit
subtraction), which both callers also call directly. The 15 other windows whose label cites qtys are foundation windows
with the vendored-crates tag. The body is core's array map (try_map with
the closure inlined), so it is registered under assets with the rust-core dependency tag, not as first-party credit.
It was allocated to node-runtime part 2 by address proximity.

Model (model/, Rust 1.95.0, release, thin LTO, overflow checks, 16 codegen units, jemalloc; ruint 1.21.1 vendored
under src/node115-l1-block-number-precompile, referenced by relative path)
------------------------------------------------------------------------------------------------------------
- src/main.rs: scale(x: [U256; 2]) -> [U256; 2] { x.map(pct) } with pct(x) = saturating_mul(U256::from(100), x).
  saturating_mul and overflowing_mul are the RE-010 stand-ins for the helper at 0x15511c0 (generic addmul over the
  limbs); scale itself compiles to a 5-byte jump into the try_map instance, which is the compared body.
- Inference, not established: the node's own names for the scaling, the quantity type (a U256 newtype in l1/src/qtys is
  likely, the bytes do not show it) and why the multiply is retried.
- Probes on the way (plain rustc, not logged): an array literal [pct(x[0]), pct(x[1])] or a tuple gave 83 to 103
  differing instruction lines; only the array map gave the node's copies of the element and of the constant.

Reproduce
---------
    python3 -B verify.py --check                     (re-derive records.json from bodies.bin and the target)
    python3 -B verify.py --build DIR --check         (compile model/ into DIR and require the same body)
    python3 -B verify.py --build DIR --survey        (codegen units 1, 2, 3, 4, 5, 6, 8, 16)
offline.log holds the output of these commands from this packet's run, plus unwind_compare_115.py for the FDE.
