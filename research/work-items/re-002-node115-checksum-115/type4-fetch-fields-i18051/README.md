# RE-002 #18051 — Does a five-byte trailer inflate the checksum length?

Storage, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 851cdd266c5a4c1bb0f183beb2fd22538ee66e16.

## Static observations

The [cache study](../type4-cache-i18051/README.md) left the origins of
three fetcher fields open. [Trace](trace.txt) shows the same initialization
in four ReadAndParseBlockFromFile specializations. ELF VAs and indexed
FDE ends are exclusive at the upper bound. The existing
[linked build](../../RE-002-node115-rocksdb-snappy-source-link/README.md)
gives the argument types and symbols. Under SysV with a hidden Status
result, RCX points to Footer, R8 to ReadOptions and R9 to BlockHandle.

| Block | Entry | Call with null prefetch buffer |
|---|---|---|
| Data | 0x6100110 | 0x61003d8 |
| Index | 0x6100470 | 0x6100738 |
| Filter partition index | 0x61007d0 | 0x6100a98 |
| Metaindex | 0x6100b80 | 0x6100e48 |

Use Data addresses below. The object passed in RSI starts at RSP+0x70.
0x61001f7 saves Footer at object+0x10. ReadOptions is copied to +0x18.
The qword copy at 0x60fecec and 0x60fecf4 places option byte +0x2c
at object+0x44. The handle pointer is saved at +0xa8.

0x610020e zero-extends trailer size T from Footer+0x34. At 0x610024c
RAX receives payload length L from BlockHandle+8. RDX becomes L+T
modulo 2^64. The two MOVQs and PUNPCKLQDQ put L in the low lane and
L+T in the high lane. MOVUPS to RSP+0x138 initializes +0xc8 and +0xd0.

Take a non-null cache with its virtual predicate true on both calls,
null prefetch buffer at +8 and zero +0x14d0 initialized at 0x61002dd.
0x61572e4 retains the object in RBX. The jump at 0x615731d and fallthrough
at 0x61576e0 reach 0x61576e9 with this same object. On a serialized hit
with verification enabled and T=5, lookup receives L+5 but 0x6156b40
receives L and the selector from the original Footer+0x30. For type 4
and L=99 these are 104 and 99. The [downstream trace](../type4-block-length-i18051/README.md)
then gives dispatcher length 100 and library length 99.

## Reproduce and limitations

Run from root with Python 3.12.3, Capstone 5.0.7, assertions enabled
and the [offline reader environment](../type4-reader-crosscheck-i18051/README.md).

```sh
p=research/work-items/re-002-node115-checksum-115/type4-fetch-fields-i18051
mkdir -p work/i18051
python3 -B "$p/fields.py" > work/i18051/fields.txt
diff -u "$p/trace.txt" work/i18051/fields.txt
(cd "$p" && sha256sum -c MANIFEST.sha256)
r=research/work-items/re-002-node115-checksum-115/type4-reader-crosscheck-i18051
bash "$r/replay.sh" > work/i18051/results.txt
diff -u "$r/results.txt" work/i18051/results.txt
```

Six existing linked functions matched 4449/4449 bytes without masks.
Pre-placement counts come from the prior report. Bridge 0x61572d0
was decoded only. All 101 single-bit operand controls rejected. Offline
reader replay matched the previous log including 0x534b1adb, 1375
accepted frames and 5500 rejected controls. No captured execution.
Assumes valid non-overflowing extents, stable objects and normal returns.
No claim of global reachability, new registration or full gate. Next
check whether a direct read after a cache miss uses the same two lengths.
