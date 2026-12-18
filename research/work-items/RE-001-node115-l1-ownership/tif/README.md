# RE-001 #3929 · BookOrder time-in-force Debug

Orderbook, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Follow-up to the [L1 inventory](../README.md) at the same source snapshot
`7b56eb22394aebca03c9651c4c6216119fa96d0e`. All addresses are ELF VAs.

## Observations

The single-user control in the parent packet matches only 22/47 bytes. A
second Rust Debug user in the same codegen unit shares the enum tables.
This experiment follows the [EIP-712 token experiment](../../RE-005-i3912-eip712-field-tokens/fields.rs).
The two functions in tif.rs are a build condition. The second function has
no claimed target match.

Two fresh rustc 1.95.0 ThinLTO builds agree on the full 47-byte reference
formatter, both PC32 relocations and both resolved tables. At
`0x51ad190..0x51ad1bf` 39/47 bytes match raw and 39/39 outside fields
[12,16) and [23,27). The first displacement leads to the five lengths at
`0x91fe90`. The second leads to `0x64a3f00` with five R_X86_64_RELATIVE
slots. The compiler emitted five R_X86_64_64 entries. Their strings agree
in order and length for Alo, Ioc, Gtc, FrontendMarket, LiquidationMarket.
[comparison.json](comparison.json) preserves both bodies, offsets, 22
same-shape candidates, and the three observed vtable paths.

* BookOrder formatter `0x5101b80` takes the address of `0x64a1bd8`.
  The first method pointer is `0x51002f0`, which calls the reference
  formatter at `0x5100388` and `0x51003f9`.
* `0x2329ea0` and `0x232a160` reference `0x642da20`. The corresponding
  method `0x23209b0` calls `0x25eacf0..0x25ead1f` at `0x2320a48` and
  `0x2320ab9`. This second 47-byte body has the same five strings but
  distinct destinations `0x5f2648` and `0x6433d50`. No sibling credit.
* The table test rejects the other 20 code matches, a one-slot pointer
  shift fails, removing the second mask fails, and 47 one-bit controls
  expose exactly eight masked positions. No target placement.

## Inference and limits

The two table-backed paths support a second orderbook member absent from the
parent's proposal because the walk stopped at a dependency. Relative to that
snapshot, propose **619** extents (226 raw, 388 relocation-only and five open)
after the packet comparison and inclusion of `0x25eacf0` once. The
[parent](../README.md) records the superseding registry allocation. These are provisional allocations. Dynamic
dispatch, the final writer method at +24, the unmatched Option caller,
downstream data placement and full unwind identity remain open. Next
rebuild the second Option path in its own caller context.

## Replay

From the repository root on Linux x86-64 with rustc +1.95.0, GNU ar,
Python 3.12, Capstone 5.0.7 and pyelftools 0.33. verify.py invokes rustc
twice with -O, ThinLTO, four codegen units, overflow checks and staticlib.
It reads the object and target as data. No target execution.

```sh
p=research/work-items/RE-001-node115-l1-ownership
python3 "$p/tif/verify.py"
(cd "$p/tif" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```
