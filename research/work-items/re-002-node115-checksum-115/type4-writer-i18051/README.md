# RE-002 #18051 — Does the writer count the tag twice?

Storage dependency, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Revision `8f2f2391a0065c6d25502a0775d472d8ca9914d2`.

## Evidence

The [reader trace](../type4-block-length-i18051/trace.txt) previously
established L+1 at the contiguous dispatcher. The separate last-byte
packet left caller ownership open. [Writer trace](trace.txt) now connects
the other side of that contract. Names follow catalogue IDs
node115-vendor-60e7200 and node115-vendor-616bd60. Bounds are indexed
FDEs with exclusive ends. Addresses are ELF VAs except labeled file offsets.

On the shown SysV path through WriteMaybeCompressedBlock, RBP holds the
Slice pointer and R12B the incoming compression byte. The first call to
0x6054680 receives that Slice in RDX. After success, 0x60e730a reloads
the full 64-bit length from Slice+8. The call at 0x60e7325 passes selector
[RBX+0x580], data [RBP], length and signed tag in EDI, RSI, RDX and ECX.
It is the only .text E8/E9 candidate to ComputeBuiltinChecksumWithLastByte.

For selector 4, 0x616bdf1 forwards RDX unchanged to RSI for 0x61db650,
including L=0. The saved CL is zero-extended, multiplied by 0x6b9083d9
and XORed with EAX modulo 2^32. With R14B != 1 the writer places that
word at stack +0x84 beside the original tag at +0x83. The second call
to 0x6054680 receives a Slice of exactly five bytes starting at +0x83.
This explains the reader's little-endian load at payload+L+1 and its
subtraction of one before calling the same helper. For the issue example
the writer's length is 99 and the reader dispatcher's length is 100.

## Reproduce

From repository root with Python 3.12.3 and Capstone 5.0.7, assertions on.

```sh
p=research/work-items/re-002-node115-checksum-115/type4-writer-i18051
mkdir -p work/i18051
python3 -B "$p/writer.py" > work/i18051/writer.txt
diff -u "$p/trace.txt" work/i18051/writer.txt
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Results and limitations

Both FDEs decoded through their ends. All 24 selected operands matched
and 7/7 single-byte mutations were rejected in memory. No masks.
Assume ordinary returns, preserved Slice and skipped optional callbacks.
Indirect callers, persistence, real selector frequency and helper arithmetic
are outside this trace. No target execution, Rust build, registration or gate.
Next test the existing Rust stored-block reader across shifted length boundaries.
