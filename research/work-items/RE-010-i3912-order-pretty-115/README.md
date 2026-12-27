# RE-010 #3912 · OrderWireSerde indented JSON writer

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis and offline Rust builds at 33ec7fd71ed. Nothing compiled or captured was run as a node.

The complete FDE at **0x2893980..0x2893c79** is the previously undecided
[Order writer](../RE-008-node115-order-json-writers/README.md). The call in
[ModifyAction](../RE-001-node115-wire-qty-normal-form/i17906-modify-order/README.md)
at 0x291e02e reaches this function. The new symbol implements Serialize for Order,
which converts to OrderWireSerde. The [holder ruling](../RE-001-node115-ownership-rules/README.md)
assigns OrderWireSerde to action-wire.

## What the comparison establishes

* The [unlinked object](body.bin) agrees on 665/761 raw bytes. All 661 bytes outside
  the 25 four-byte ELF relocation fields agree. The verifier checks the complete set of
  outward operands and each field's form. [placed.bin](placed.bin) agrees on 761/761
  after computing the displacements from **target destinations**. No independent link is claimed.
* The object CIE, resolved FDE including padding, personality and LSDA agree. The verifier
  recomputes the link fields against the original ELF and checks the shared unwind ledger.
* The calls through +50 and +63 both reach the 915-byte [decimal formatter](../RE-004-node115-wire-qty-decimal-string/README.md).
  The build uses that implementation for price and size. Literal fields +252, +326, +434,
  +485 and +538 name a, b, p, s and r. The two 55-byte wrappers name t and c. The c call
  is skipped when the option is absent. At +631 the writer copies the 16-byte Compound from
  rsp+8 to rsp+0x20 before calling end at +646. The overflow Location agrees at
  serde_json/src/ser.rs line 2022, column 9 after stripping the differing build prefixes.
* All 11 distinct direct helpers defined by these objects agree outside their own relocation
  fields. The two **nested** map entries reached via t and c have different lengths in this
  build, 2,219 vs 1,244 at 0x2598f40 and 231 vs 275 at 0x2595e40. See the independent
  [field comparison](../RE-001-node115-wire-qty-normal-form/i17906-order-fields/README.md).
  Remaining helper operands, sdallocx and unwind-resume linkage, and recursive data identity
  are open. No component gate changes.

## Source and controls

[order.patch](order.patch) applies to a scratch copy of the MIT RE-008 harness.
It gives the two constant-key fields and end separate functions, inlines the order-type
writer into map serialization, and puts the Trigger declaration after Order. These are
reproducing choices. The original author's source organization is unknown.

The initial 715-byte experiment used the RE-008 decimal stand-in. A scoped move of the
serializer after writing its fields produced the 761-byte layout. A later control with
the real formatter also gave 761 bytes when finishing directly. The scope alone is not
necessary. Deriving the outer fields in that experiment preserved the root body but
gave a 102-byte t wrapper. Keeping Trigger first gave four extra bytes of trailing FDE
padding. The final two clean builds agree on the body, helper records and unwind bytes.
[offline.log](offline.log) lists every target and the 12 rejected corruptions.

## Reproduce

Linux x86-64, rustc 1.95.0, eight codegen units for the writer, ThinLTO and overflow
checks enabled. The dependency builds use the two locked offline harnesses. The build
skips native allocator linkage and does not execute a generated binary.

```sh
P=research/work-items/RE-010-i3912-order-pretty-115
bash "$P/build.sh" work/order-pretty-a
python3 -B "$P/verify.py" --build work/order-pretty-a --controls
python3 -B "$P/verify.py" --controls
python3 -B -m unittest tests.test_i3912_order_pretty_115
```
