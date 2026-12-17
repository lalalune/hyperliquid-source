# RE-005 #3912 · Nested order asset key

Action-wire, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Does the five-byte key `asset` select the same slot as `a` in the
[order map reader](../is-buy-sz-3924/README.md)?

## Static observations

[Selected bytes](reader.log) recheck the final calls on the
[batch, modify and placement paths](../limit-px-3924/README.md).
All three target ELF VA 0x205bdd0. Key tag 15 selects 0x205c163
through table 0x5dd1fc. Table 0x5dd238 uses length minus one.

* Length 1 selects 0x205c180. Table 0x5dd260 at byte minus 0x61
  sends `a` to 0x205c1a0. Length 5 selects 0x205c208. After the
  initial i and c branches, comparisons against 61 73 73 65 74
  send `asset` to 0x205c1a0 too. A final T takes 0x205c3bb (7).
* Both successes clear EAX. Table 0x5dd2b0 entry 0 selects 0x205c3f5.
  Before value conversion it tests rsp+0x168 for 1. The occupied branch
  at 0x205d80e uses `a` (0x5e52ab) with the duplicate-field template
  at 0x43351a. The absent path at 0x205ca3c uses the same byte with
  the missing-field template at 0x4325c4.
* Calls at 0x205c465 and 0x205c865 reach 0x1feef00. Its tag 3 copies
  a dword, tag 4 checks that the upper 32 bits are zero and tag 5
  tests a sign-extended byte for nonnegativity. Success tag 9 carries
  the dword at +4. The reader saves it at rsp+0xac and sets the
  presence flag at 0x205c050. The load at 0x205ce49 feeds the store
  at 0x205d0fb to output +0x40.

## Interpretation and checks

The common dispatch and duplicate check support one u32 field. In
`src/action-wire/src/user/orders.rs`, standalone OrderAction::decode
accepts fixstr `asset` only in nested Order maps. The existing reader
records the exact alias span for canonical comparison. The writer emits
`a`. NamedAction::parse and SignedAction::signing_body stay strict.

[Before](before.log) applies only the order_signing.rs test diff to
347aadbdbf2c9ba414426418d0f72989f0eaf642. The asset and combined tests
failed on modify case 4 (exit 101). [After](after.log) uses the full
patch on ff52d4920c48c46e736543b7319bef54994069d4 with unchanged
action-wire and parent fixtures between bases. Six alias tests passed,
also included in 29/29 order, envelope and signing checks. The logs
include input hashes and exact commands from repository root with
`export CARGO_TARGET_DIR=work/asset3912/target`. Compilation lines
containing checkout paths are omitted. Stable Rust 1.97.1 was available
here. Pinned 1.95.0 and repository-wide checks remain with integration.

[Fixtures](../orders.tsv) cover zero and u32::MAX, mixed and repeated
aliases, and the unrelated outer modify flag. Controls include both
duplicate orders, -1, 2^32, nonminimal widths, case, cancel and TWAP.
These rejections bound the Rust codec. Native unknown-field handling,
map permutations, nonminimal encodings and complete helper behavior
remain open. The Option result cannot report error precedence.
No target execution, signing, byte identity or gate claim. Next trace
the length-five c branch and its optional slot.

## Static replay

Run `make index fde-index` at repository root, then compare this Bash
output to reader.log. FDEs bound the excerpts. Selected data VAs equal
file offsets and code VAs subtract 0x1000. Table offsets are signed
relative to each base. Symbol annotations omitted, no bytes masked.

```bash
set -eo pipefail
node=artifacts/node/115/hl-node
objdump --version | head -1
python3 --version
python3 - <<'PY'
import hashlib
from pathlib import Path
b = Path('artifacts/node/115/hl-node').read_bytes()
digest = hashlib.sha256(b).hexdigest()
assert digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('RE-005 #3912 Linux x86-64 #115', digest)
for va in (0x20bec59, 0x20c9e24, 0x21f200d):
    raw = b[va-4096:va-4096+5]
    dst = va + 5 + int.from_bytes(raw[1:], 'little', signed=True)
    assert raw[0] == 0xe8 and dst == 0x205bdd0
    print(f'{va:x} {raw.hex()} call {dst:x}')
for base, indices in [(0x5dd1fc,[14]), (0x5dd238,[0,4]), (0x5dd260,[0]),
                      (0x5dd2b0,[0,7]), (0x5db87c,[2,3,4])]:
    for i in indices:
        raw = b[base+i*4:base+i*4+4]
        dst = base + int.from_bytes(raw, 'little', signed=True)
        print(f'{base:x}[{i}] {raw.hex()} -> {dst:x}')
for va,n in [(0x5e52ab,1), (0x43351a,22), (0x4325c4,20)]:
    print(hex(va), b[va:va+n])
PY
grep -E '^0x(205bdd0|1feef00)' work/index/node-115-fde.tsv
objdump -w -Mintel -d --start-address=0x205bdd0 --stop-address=0x205e2a2 "$node" |
  sed -nE '
    /^ 205b(dea|e6a):/p
    /^ 205c(050|060|077|084|0d4|0d8):/p
    /^ 205c119:/,/^ 205c132:/p
    /^ 205c163:/,/^ 205c1a2:/p
    /^ 205c208:/,/^ 205c253:/p
    /^ 205c3bb:/,/^ 205c403:/p
    /^ 205c(43b|43d|465|470|474|47a|47e|485):/p
    /^ 205c85b:/,/^ 205c889:/p
    /^ 205c(8e2|8e6|a1b|a32|a3c|a43|a48|a67|a78|e49|e50|e58):/p
    /^ 205d(099|0b9|0fb|80e|81e|825|82a|849|864|86e):/p
  ' | sed 's/ <.*//'
objdump -w -Mintel -d --start-address=0x1feef00 --stop-address=0x1fef1cc "$node" |
  sed -nE '
    /^ 1feef07:/,/^ 1feef23:/p
    /^ 1feef31:/,/^ 1feef39:/p
    /^ 1feefa4:/,/^ 1feefba:/p
    /^ 1fef(01b|020|11c|11f|122|1ab|1ae):/p
  ' | sed 's/ <.*//'
```
