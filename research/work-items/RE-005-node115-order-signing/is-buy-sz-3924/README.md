# RE-005 #3924 · Nested order side and size keys

Component action-wire, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Does the order map reader use the same value paths for `isBuy` and `b`,
and for `sz` and `s`? This extends the [price trace](../limit-px-3924/README.md)
at 45693e2a97f080c09c925042bb455a3feb586099.

## Static observations

[Selected bytes](reader.log) recheck the final batch, modify and placement
calls at ELF VAs 0x20bec59, 0x20c9e24 and 0x21f200d. All target 0x205bdd0.
The FDE ends at 0x205e2a2. For key tag 15, table 0x5dd1fc selects
0x205c163. Table 0x5dd238 indexes length minus one. Single bytes use
0x5dd260 indexed by byte minus 0x61.

* Length 5 takes 0x205c208. The initial 0x69 branches to 0x205c39d
  for 73 42 75 79. Success sets AL to 1, like `b` at 0x205c8f8.
* Length 2 takes 0x205c2cc. Bytes 73 7a select 3, like `s` at 0x205c8f1.
  Mismatches on either byte and failed suffix comparisons after the
  initial i above take 0x205c3bb, selecting 7.

Table 0x5dd2b0 maps 1 to 0x205c693. The slot at rsp+0xc8 starts at 2.
The tag-zero path stores the payload byte there at 0x205c6e5. An
occupied slot branches to 0x205d873 and references `b` at 0x5e5244.
Field 4 instead checks rsp+0xa0 and references `r`. Field 3 goes to
0x205c5a4, testing rsp+0xb0 against 2^63. The occupied branch at
0x205da69 references `s` at 0x5e52a9. The free path calls 0x200e0c0
at 0x205c60f, also called for price at 0x205c566. On result tag 9
the size words go to rsp+0xb0, +0x1c0 and +0x248. Selected success
stores at 0x205d0b1..0x205d0bc and 0x205d108 place those words at
output +0x18/+0x20/+0x28 and the side byte at +0x44.

## Implementation and checks

The shared dispatch supports accepting both spellings for each field.
Only standalone OrderAction::decode enables these nested fixstr keys.
The reader records each consumed alias and its position, then checks the
writer's exact short key there and compares all intervening bytes.
NamedAction::parse and SignedAction::signing_body retain strict parsing.

[Offline test output](offline.log) includes versions, file hashes and
commands from the repository root. Apply only the order_signing.rs test
diff on e934c4c3f5f7d7558628b6d3f22388cac305b668 to reproduce the three
failures on modify case 4. All four checks pass with the implementation.
The two suites passed 22/22 after refreshing to
0c69005167072d9782df8e6b769a0ecfec3be4a0. Cases 4, 10 and 11 cover
both sides, maximum supported size and zero. Batch and placement case 2
exercise mixed and repeated keys including limitPx. Controls include
isBid, case, nonminimal headers, duplicate keys, wrong value type,
decimal spelling, builder shares and TWAP.

These controls bound the Rust codec. Native unknown-field skipping,
arbitrary ordering, non-fixstr headers, error details and helper closure
remain outside this change. No captured execution, binary comparison or
gate claim. Next trace the other length-five branch for the asset slot.

## Static replay

Run `make index fde-index` then the Bash block below at repository root.
Compare stdout to reader.log. The selected data VAs equal file offsets.
Code VAs subtract 0x1000 for file access. Offsets in the tables are
signed relative to the table base. Symbol annotations are omitted and
no bytes masked.

```bash
set -eo pipefail
python3 - <<'PY'
import hashlib
from pathlib import Path
b = Path("artifacts/node/115/hl-node").read_bytes()
digest = hashlib.sha256(b).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-005 #3924 Linux x86-64 #115", digest)
for va in [0x20bec59, 0x20c9e24, 0x21f200d]:
    raw = b[va-4096:va-4096+5]
    dst = va + 5 + int.from_bytes(raw[1:], "little", signed=True)
    assert raw[0] == 0xe8 and dst == 0x205bdd0
    print(f"{va:x} {raw.hex()} call {dst:x}")
for base, indices in [(0x5dd1fc,[14]), (0x5dd238,[0,1,4]),
                      (0x5dd260,[1,18]), (0x5dd2b0,[1,3,4,7])]:
    for i in indices:
        raw = b[base+4*i:base+4*i+4]
        dst = base + int.from_bytes(raw, "little", signed=True)
        print(f"{base:x}[{i}] {raw.hex()} -> {dst:x}")
for va in [0x5e5244, 0x5e52a9, 0x5e52a8]:
    print(hex(va), b[va:va+1])
PY
grep '^0x205bdd0' work/index/node-115-fde.tsv
objdump -w -Mintel -d --start-address=0x205bdd0 --stop-address=0x205e2a2 artifacts/node/115/hl-node |
  sed -nE '
    /^ 205b(dea|e0d|e81|e8f):/p
    /^ 205c(077|084|0d4|0d8):/p
    /^ 205c119:/,/^ 205c132:/p
    /^ 205c163:/,/^ 205c19e:/p
    /^ 205c208:/,/^ 205c20f:/p
    /^ 205c2cc:/,/^ 205c2e3:/p
    /^ 205c39d:/,/^ 205c3f3:/p
    /^ 205c(48a|492|566|5a4|5ae|5b6):/p
    /^ 205c605:/,/^ 205c648:/p
    /^ 205c(64d|689|68e|693|69b):/p
    /^ 205c6d8:/,/^ 205c6ff:/p
    /^ 205c8f1:/,/^ 205c8fa:/p
    /^ 205c98d:/,/^ 205c9a5:/p
    /^ 205c(a9d|aa5|aa8|aaa|b08|d82|df8|e39|e50|e58):/p
    /^ 205cb8d:/,/^ 205cbb4:/p
    /^ 205d(099|0b1|0b5|0b9|0bc|100|108|883|88f|8e8|a79|a85):/p
  ' | sed 's/ <.*//'
```
