# RE-002 #18051 — What length reaches verification after a serialized cache miss?

Storage, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base d2815940594df9670c4ddd221d5999e12213da8f.

## Evidence

The [field study](../type4-fetch-fields-i18051/README.md) followed a hit.
[Trace](trace.txt) follows two miss paths in the indexed FDE
[0x61572d0,0x6159c3a), ELF VAs. Start at 0x61576e9 with RBX pointing to
the fetcher. AL zero after 0x61568f0 falls through. Take successful option
preparation, null prior status buffers, a nonnull pointer tested at
0x61589e6 with its +0x68 flag clear, nonzero R13 after the global load,
TLS level at most one and fetcher byte +0xc2 zero. Calls return normally
and preserve SysV callee-saved registers. The trace lists taken conditional
edges for each walk and prints the union of instructions in VA order.

* Virtual slot +0x38 returns true. At 0x6158aee the stack arguments include
  null scratch and the address of fetcher+0x120.
* False takes 0x6158d3e. Select +0xc0 nonzero and stored length at most
  4999. The inline address +0x148 passes via +0x118 to 0x6158ebf.

Both call 0x6043b50 with RCX from the handle, R8 from +0xd0 and R9
addressing +0x108. The read and output Slice interpretation follows from
the two consumers. A nonzero status byte at +0xf8 diverts at 0x61578b0.
Only equality of +0x110 and +0xd0 takes 0x61578c7 to 0x6158f90.
A short or oversized return misses that edge. Zero Footer+0x34 skips the
tag path. Zero +0x44 falls through to a tag load without verification.
Otherwise 0x61596a8 calls 0x61537c0 with ESI from signed Footer+0x30,
RDX from +0x108 and RCX from +0xc8. The MOVs preserve the option flags.

Thus for stable fields, selector 4 and a five-byte trailer, the read
requests and checks L+5 while verification receives L. The
[dispatcher](../type4-block-length-i18051/README.md) gets L+1 and XXH3
gets L. At L=99 the respective sizes are 104, 99, 100 and 99. The inline
branch above is conditional on size. Its bound does not apply to XXH3.

## Reproduce

From root with assertions enabled, Python 3.12.3, Capstone 5.0.7 and the
[reader environment](../type4-reader-crosscheck-i18051/README.md).

```sh
p=research/work-items/re-002-node115-checksum-115/type4-miss-i18051
mkdir -p work/i18051
python3 -B "$p/miss.py" > work/i18051/miss.txt
diff -u "$p/trace.txt" work/i18051/miss.txt
(cd "$p" && sha256sum -c MANIFEST.sha256)
r=research/work-items/re-002-node115-checksum-115/type4-reader-crosscheck-i18051
bash "$r/replay.sh" > work/i18051/results.txt
diff -u "$r/results.txt" work/i18051/results.txt
python3 -B -m unittest discover -s tests -p 'test_checksum115*.py'
```

## Results and limits

Two conditional walks, 221 distinct instructions, 27/27 last-byte
mutations rejected. Reader replay matched the prior log including
0x534b1adb, 1375 accepted frames and 5500 rejected controls. 33 tests
passed. No model change, captured execution, masks, compiled comparison
or gate request. The walks establish caller operands under stated
conditions. They do not establish actual file contents, virtual target
identity or runtime reachability. A separate question is the origin of
the buffer on the other verifier edge at 0x6159035.
