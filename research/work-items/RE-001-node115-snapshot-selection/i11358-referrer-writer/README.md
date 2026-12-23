# RE-001 #11358 · Which serializers consume the referrer result?

Node runtime / info-api. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree f00aaa6bfb03b4c52d03ea4b3193ee0ce6fe956c. Static only.

## Evidence

Change types: non-ui

Proof of change: i11358-referrer-cli stops at the writer. The catalogue
labels the 80-byte writer L4. The call at ELF VA 0x273bc6d on that CLI
route binds it to referrer output. RE-009-node115-abci-collection-state-writers
left the element serializers external. This check connects the writer's
actual calls to the separately compiled JSON and RMP sequence windows,
including the iterator length calculation at both receiving ends.

* 0x26a4997 checks length nine and compares all bytes to /dev/null.
  Equality returns zero before path processing. Otherwise the path component
  helper (0x64e0938 -> 0x5cab560, inferred next_back) supplies a tag.
  Only tag 9 enters extension handling. The scan excludes '..', searches
  backward and rejects a dot at index zero. Thus component '.rmp' falls
  through, 'x.RmP' selects RMP and 'x.rmp.' falls through. These deductions
  assume a normal component returned by the helper.
* 0x26a4a64 passes the suffix and 0x4659e5 length 3. Unequal lengths
  return false. Equal length takes the scalar loop at 0x159fd98, folding
  each byte with bit 5 when unsigned byte minus 65 wraps to a value below
  26. The identical comparison body labelled mime need not imply mime
  ownership here. False uses two spaces at 0x5f3cc0 and 0x252c440.
  True uses 0x22503c0. Both receive the 72-byte iterator at stack +0x18,
  respectively via RSI and RDX. Tag 2 uses two pointer differences,
  each shifted by four and multiplied modulo 2^64 by the inverse of five.
  For integral 80-byte spans this sums the row counts. Other tags use +0x40.
* JSON requires RAX zero and capacity unequal to 2^63. RMP requires
  result word 2^63+4. Both reach 0x26a4c39. Only zero from 0x15020f0
  permits 0x15024a0 with buffer, length, path, path length and saved RCX
  in R8. Nonzero capacity gates release with RAX preserved.

## Reproduce

Test results: Python 3.12.3, Capstone 5.0.7 Intel, GNU binutils 2.42.
From root with assertions enabled, no captured execution.

```sh
p=research/work-items/RE-001-node115-snapshot-selection/i11358-referrer-writer
python3 "$p/replay.py" | diff -u "$p/trace.txt" -
readelf -rW artifacts/node/115/hl-node | grep 64ee178
objdump -d -Mintel --start-address=0x63f0a50 --stop-address=0x63f0a60 artifacts/node/115/hl-node
```

Runtime logs: trace.txt includes FDE headers, VA ranges, instructions,
slot resolutions and full body hashes. Text offsets subtract 4096.
The last call goes to _Unwind_Resume@plt (slot 0x64ee178), outside the
FDE set. Two in-memory controls substitute valid destinations inside
masked fields and fail binding. The other 14 calls land on decoded FDE starts.

## Implementation and comparison

Reused recorded Rust objects at the reference tree, no new build. Exact
source packets and symbols in trace.txt. Raw matches 1117/1181 writer,
1792/1886 JSON and 2028/2120 RMP. Only four bytes per recorded PC32,
PLT32 or GOTPCREL relocation excluded, zero remaining differences.
All three already registered. Controller can annotate the writer's CLI
use. No new window or gate. Stand-in row types, downstream serializer
operands, unwind behavior, actual filesystem effects and whole ELF remain
unverified. Next trace the staged output and failure edges at 0x15024a0.
