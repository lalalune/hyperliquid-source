# RE-005 #3924 · Nested order price in action-wire

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Before and after test base `e47aa0af5a1801935884e26b81d24475b10f8046`.
Commit base `df8e82b4efce94961dcc1f0bc57f73c395386d3a` has identical action-wire sources and parent fixtures.
Static analysis and independent Rust decode tests only.

## Reader observations

[Selected bytes and direct calls](reader.log) use ELF VAs. The #115
[MessagePack Action reader](../../RE-010-action-msgpack-struct-any-115/README.md)
calls 0x1b38990 at 0x2bd6198 and jumps via 0x609c20 at 0x2bd623b.
Entries 2, 12 and 14 load BatchModifyAction, ModifyAction and OrderAction
at 0x616cd8, 0x5ffd46 and 0x616d71. The three call chains in the log
converge at 0x205bdd0. In the modify map, 0x20c9b44 checks length 5,
0x20c9b50/5a compare `order` at 0x5fec68, 0x20c9cc5 sets field 1 and
0x20c9dc3 selects the path to the call at 0x20c9e24.

Within the 0x205bdd0..0x205e2a2 unwind range, 0x205c163 indexes
0x5dd238 by length minus one. Length 7 tests all bytes of `limitPx`
at 0x205c2e8..0x205c336. A mismatch selects 7. Length 1 uses
0x5dd260 indexed by byte minus 'a'. Both `p` and `limitPx` set AL to 2,
while `s` and `sz` set 3. Table 0x5dd2b0 sends 2 to 0x205c4fb,
which checks the same slot at rsp+0x90 before calling 0x200e0c0.
The occupied branch at 0x205da07 references `p` at 0x5e52f7.

## Interpretation and limits

Standalone `OrderAction::decode` accepts fixstr `limitPx` at the nested
price key. Only consumed alias spans compare as `p`. Existing field order,
decimal spelling, other bytes and strict named parsing remain enforced.
[Offline output](offline.log) contains the commands and raw test sections.
Apply only the test diff to the base for the first run. Modify case 4
failed there. With the patch, that case and mixed and all-long price
keys in batch and placement case 2 decode like the parent short maps.
Controls cover size, grouping, case, length, duplicate and decimal mutations.
These rejection rules bound the local codec. Native error details, arbitrary
map ordering, other aliases, helper closure and byte identity remain open.
Next trace the size slot at 0x205c5a4. No gate requested.

## Replay selected reader bytes from repository root

Use `make fde-index` for unwind ranges. Read signed table offsets relative
to each table base and rel32 calls relative to the next instruction.
The selected .rodata VAs equal file offsets and .text VAs subtract 0x1000.
No instruction masks. The disassembly excerpt omits symbol annotations.

```sh
python3 - <<'PY'
import hashlib
from pathlib import Path
b=Path('artifacts/node/115/hl-node').read_bytes()
digest=hashlib.sha256(b).hexdigest()
assert digest=='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('Linux x86-64 #115',digest)
for va,size in [(0x616cd8,17),(0x5ffd46,12),(0x616d71,11),(0x5fec65,8),(0x5e52f7,1)]:
 print(hex(va),b[va:va+size])
for base,entries in [(0x609c20,[2,12,14]),(0x5dd238,[0,1,6]),(0x5dd260,[15,18]),(0x5dd2b0,[2,3])]:
 for i in entries:
  raw=b[base+i*4:base+i*4+4]
  print(f'{base:x}[{i}] {raw.hex()} -> {base+int.from_bytes(raw,"little",signed=True):x}')
for va in (0x2bd6198,0x2bd71ce,0x20758ae,0x211fb06,0x1febd32,0x268d111,0x21ee1ac,0x20bec59,0x2bd6fe5,0x20c9e24,0x2bd6b77,0x20c89c1,0x1fe9b02,0x267b6f8,0x21f200d,0x205c566):
 raw=b[va-4096:va-4096+5]
 assert raw[0]==232
 print(f'{va:x} {raw.hex()} call {va+5+int.from_bytes(raw[1:],"little",signed=True):x}')
PY
objdump -Mintel -d --start-address=0x205bdd0 --stop-address=0x205e2a2 artifacts/node/115/hl-node | sed -nE '/^ 205c(16[36a]|17.|18.|19.|2[c-f].|3[012].|330|336|3bb|3bd|3c1|3e0|3e5|3ec|3f0|3f3|4fb|505|50d|8f1|8f3|90d|90f):|^ 205da17:/p' | sed 's/ <.*//'
```
