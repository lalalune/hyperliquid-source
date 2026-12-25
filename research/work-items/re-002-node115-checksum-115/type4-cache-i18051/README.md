# RE-002 #18051 — Which cache hits reach the type-4 verifier?

Linux x86-64 node #115, storage, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 923c6b201ef25c9c2f25c3586ef98702d0fceba1.

## Observation and interpretation

[Trace](trace.txt) uses ELF VAs and exclusive indexed FDE ends. Earlier
[block evidence](../type4-block-length-i18051/README.md) began at
0x61537c0. Of eight .text E8/E9 candidates this packet follows 0x6156b40.

On the modern footer path with the five-byte trailer, 0x6169240 supplies
5 to the byte store at Footer+0x34. After version and size checks,
0x6168f2d addresses the last 53 bytes. The first signed byte goes to a
dword at +0x30 before the unsigned bound check. Thus 4 passes, 5 and
0xff branch away. A stored field alone does not imply a successful decode.

In TryGetSerializedBlockFromPersistentCache take the enabled path with
successful LookupSerialized (status low byte zero), no old buffer and
normal returns. RBX is this. Lookup gets [RBX+0xd0] in R8 and returns
the data pointer through stack+8. At 0x6156ac9 RCX receives [RBX+0xc8].
RSI receives [RBX+0x10], inferred Footer pointer. A zero trailer size at
+0x34 skips both verification and the tag load. A nonzero size and zero
[RBX+0x44] load only the tag. With both nonzero, 0x6156b32 reads +0x30
into ESI and the call forwards the pointer in RDX and unchanged RCX.
The returned status is copied to +0xf8. The tag load uses data[RCX]
after reloading the fields. Given selector 4 and payload length 99 this
feeds 100 bytes to the dispatcher and 99 to the library helper.

## Reproduce and limits

From root, Linux Python 3.12.3 and Capstone 5.0.7, assertions enabled.

```sh
p=research/work-items/re-002-node115-checksum-115/type4-cache-i18051
mkdir -p work/i18051
python3 -B "$p/cache.py" > work/i18051/cache.txt
diff -u "$p/trace.txt" work/i18051/cache.txt
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest discover -s tests -p 'test_checksum115*.py'
```

33 tests passed. All 17 operand mutations rejected. Rechecked three
existing [linked bodies](../../RE-002-node115-rocksdb-snappy-source-link/README.md)
against #115 without masks, 7253/7253 bytes after placement. Before counts
are from that build's report. No new compilation, registration, gate or
target execution. Indirect calls and runtime file identity remain open.
Next establish the Footer pointer and both length initializers in a caller.
