# RE-001 #3929 · JSON Book stride and cleanup

Foundation, rust-core and rust-alloc. Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference e558ef9e57044b574eaedf34351c5647cdc0fb97. Static ELF virtual
addresses with exclusive ends.

**Finding.** The enclosing vector has a **288-byte stride**. The two
40-byte release sizes in the [outer drop's caller](README.md) belong
to a separate allocation on the error arm.

## Evidence

The 85-byte FDE at 0x1da01a0 compares zero minus the leading word.
Only signed minimum overflows. Without overflow, 0x1da01d5 tail-jumps
to 0x1db8440 with RDI unchanged. Otherwise the pointer from +8 goes to
0x1daeb80. Both the ordinary path and the landing pad at 0x1da01da
release this pointer with size 0x28 via 0x64df4a0.

The [JSON reader](../RE-006-node115-book-json-readers/README.md) at
0x1f71600 has two temporary results. Its exception table links four
ranges to pads passing those addresses to 0x1da01a0. The two ordinary
continuations copy 0x120 bytes to RSP+0x180, also passed directly to
0x1db8440 at 0x1f7329d.

| Temporary | Protected range starts | Pads | Calls to result drop | Ordinary copy |
|---|---|---|---|---|
| RSP+0x4b8 | 0x1f72848, 0x1f74379 | 0x1f748a3, 0x1f747b4 | 0x1f748b0, 0x1f747c1 | 0x1f72868 |
| RSP+0x398 | 0x1f73220, 0x1f7438b | 0x1f7488c, 0x1f7479d | 0x1f74899, 0x1f747aa | 0x1f73240 |

The [previous visitor comparison](../RE-001-node115-l1-order-writers/README.md)
already connects 0x2677580 to the reader. At 0x2677649 it passes
four bytes at 0x45a118 (`Book`) and count eight. On the non-sentinel
arm it stages two words plus 0x110 bytes. Independent size witnesses:

* At 0x26775e0, the destination index is multiplied by eight, increased
  by the original index and shifted left five. The copy size is 0x120.
* Slot 0x64e6010 at 0x26776a1 resolves to 0x43bce50. Its 0x43bce76
  sequence passes alignment 8 and size 0x120 to 0x43bd550.
* The failed-read loop at 0x26776e6 and its unwind continuation at
  0x2677775 step 0x120 per drop. Both deallocation paths multiply by
  32 then nine. [stride.log](stride.log) preserves the raw slices.

## Interpretation and limits

The [generic result comparison](../RE-002-node115-json-result-variants-link/README.md)
uses a layout representative. The Book interpretation follows the
reader's caller and the paired cleanup sites. This resolves the stride
question without assigning that representative's Rust type name to
the node. The concrete error type, in-memory padding and indirect
callers remain open. No additional window or gate credit.

## Reproduce

From repository root. Tested on macOS arm64, Python 3.14.5, Capstone
5.0.7. The tests alter ten individual instruction bytes after checking
the node digest, then independently redirect a decoded exception entry
to the other temporary's landing pad. No node code runs.

```sh
p=research/work-items/RE-001-node115-book-outer-drops
python3 -B "$p/stride.py" | diff -u "$p/stride.log" -
python3 -B -m unittest discover -s tests -p test_book_outer_stride_115.py
```
