# RE-002 #18051 — Which length reaches each direct block verifier call?

Storage, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `740e39ba7c57e09554e2e80ddb63f7e958b00018`.

## Evidence

The [cache scan](../type4-cache-i18051/trace.txt) listed eight rel32
candidates. The [miss study](../type4-miss-i18051/README.md) left the
buffer at 0x6159035 open. [This trace](trace.txt) decodes from indexed
.eh_frame FDE starts through exclusive ends, checks each direct call
to 0x61537c0 and walks from the last RCX load. Every selected walk has
zero intervening calls or writes to RCX or its subregisters. Addresses
are ELF VAs. The trace includes file offsets and full FDE body hashes.

| Call VA | SysV length source | Pointer observation |
|---|---|---|
| 0x61198f4 | [RDI+8] | R9 takes [RDI], RDX includes an offset |
| 0x6156b40 | [RBX+0xc8] | RDX saved at +0x108 |
| 0x6159035 | [RBX+0xc8] | +0x108 via RAX |
| 0x61596a8 | [RBX+0xc8] | +0x108 directly |
| 0x615a59a | [RBX+0xc8] | RDX saved at +0x108, RCX at +0x110 |
| 0x615a66c | [RBX+0xc8] | +0x108 via RAX |
| 0x6189947 | [RBP-0x1bb0] | [RBP-0x1a30] |
| 0x618a404 | [RBP-0x1bb0] | [RBP-0x18d0] |

At 0x6157650 take the +0xa0 zero path. FilePrefetchBuffer::TryReadFromCache
gets the handle offset in RCX, stored size from +0xd0 in R8 and the
address of +0x108 in R9. With a true return at 0x61576a5, nonzero
Footer+0x34 and enabled verification (+0x44), 0x61588c0 reloads the
distinct +0xc8 length. Two MOVs preserve the option comparison flags.
0x6159024 reads the signed selector from Footer+0x30 before replacing
RDX with the returned Slice pointer. This identifies the buffer source
on the selected prefetch hit under normal returns and stable fields.

Given the [fetcher layout](../type4-fetch-fields-i18051/README.md)
and a five-byte trailer, the request is L+5. With selector 4 the
[verifier](../type4-block-length-i18051/README.md) takes L, passes L+1
to the dispatcher and the helper receives L. For L=99 this gives
104, 99, 100 and 99. The two paths in the 0x6159d80 FDE independently
use the same field offsets. Their object construction is unproven.
ReadTablePropertiesHelper uses the same stack slot for both calls
despite distinct data pointers. 0x6187242–0x618724c copies a qword
from RBP-0x1aa8 into that slot. This local observation does not prove
a reaching definition across all paths or the original field type.

## Reproduce

From the repository root with Python 3.12.3, Capstone 5.0.7 and assertions
enabled. The reader replay uses rustc and cargo 1.95.0 and libxxhash 0.8.2.

```sh
p=research/work-items/re-002-node115-checksum-115/type4-verifier-inputs-i18051
mkdir -p work/i18051
python3 -B "$p/inputs.py" > work/i18051/inputs.txt
diff -u "$p/trace.txt" work/i18051/inputs.txt
(cd "$p" && sha256sum -c MANIFEST.sha256)
r=research/work-items/re-002-node115-checksum-115/type4-reader-crosscheck-i18051
bash "$r/replay.sh" > work/i18051/current.txt
diff -u "$r/results.txt" work/i18051/current.txt
python3 -B -m unittest discover -s tests -p 'test_checksum115*.py'
```

## Comparison and limits

8/8 .text E8/E9 candidates confirmed, 28/28 instruction mutations rejected.
Rechecked two [previously linked bodies](../../RE-002-node115-rocksdb-snappy-source-link/README.md)
without masks. The prior build recorded 143/147 and 13965/15167 equal
bytes before placement. All 15314 placed bytes match the target.
[Reader results](../type4-reader-crosscheck-i18051/results.txt) replayed
unchanged including 0x534b1adb, 1375 accepted and 5500 rejected frames.
33 focused tests passed. No new compilation comparison, registration,
shared source change, captured execution or gate request. Indirect edges
and actual file selection remain unknown. A separate layout question
is whether the pair at 0x61198c9 is a BlockHandle on every incoming path.
