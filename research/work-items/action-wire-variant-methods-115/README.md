# Node #115 action-wire variant dispatch inventory

This packet records the raw dispatch table and the immediate per-arm call shape for an adjacent action-wire variant dispatcher. It extends the existing `action-dispatch` packet's bounded work from the separate classifier at `0x36c30f0`; it does not relabel these arms as source enum variants or claim runtime semantics.

- Component: `action-wire`
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Question: Which relative table target does each numeric tag index select at `0x36c3180`, and which targets contain an immediate RIP-relative indirect call through a statically relocated slot?
- Coordinates: linked ELF virtual addresses; table entries are signed little-endian 32-bit offsets relative to table VA `0x79b120`.
- Inputs: captured target artifact only; no reference source text used.

## Reproduce

```sh
python3 tools/action_wire_variant_methods_115.py --out /tmp/action-wire-variant-methods-115
python3 -m unittest tests.test_action_wire_variant_methods_115
```

The script checks the full target digest, reads only mapped `.text` and `.rodata`, parses `.rela.dyn` directly, and refuses table targets outside the recorded FDE extent. It does not execute the captured binary. `arms.tsv` gives all 92 indices (`0x86..0xe1`), target addresses, observed 12-byte prefixes and, where found, exact call site, GOT slot and `R_X86_64_RELATIVE` addend.

## Evidence

The dispatcher bytes at `0x36c3180` perform `tag - 0x86`, select index `0x14` when the unsigned comparison is below the base, load a signed table-relative target from `0x79b120`, add the table base, and jump through it. The indexed table has 92 unique targets within the `.eh_frame` FDE extent `0x36c3180..0x36c5348` (8,648 bytes). The next-index FDE inventory independently records that extent; an FDE is an unwind range, not proof of a source function boundary.

Across the 92 target prefixes, 20 contain a RIP-relative indirect call whose slot has an `R_X86_64_RELATIVE` relocation; 72 begin with `mov byte ptr [rsp+disp32], 0`. The call slots resolve to 20 static addends recorded in `arms.tsv`. These are byte-level dispatch and relocation observations. They do not establish that every numeric tag is accepted, identify source-level names, explain the called methods, or prove the full semantics of any arm.

## RE-005 #3912 duplicate-call controls

On c3d6659cdce9b476be3652837e606af495080d1e after #10859, counting arms alone
accepted an inventory that lost one of the measured slots or relocation addends.
This blocked validation of the dispatcher’s 20 distinct static destinations.
The first two call rows (tags 0x87 and 0x91) give a concrete control pair.
GNU binutils 2.42 and Python 3.12.3, static only, no normalization.

```sh
objdump -d -Mintel --start-address=0x36c3180 --stop-address=0x36c5348 artifacts/node/115/hl-node | grep -E '36c3b09:|36c3fdd:'
readelf -rW artifacts/node/115/hl-node | grep -E '^0*64e8e(68|88) '
```

```text
 36c3b09:	ff 15 59 53 e2 02    	call   QWORD PTR [rip+0x2e25359]        # 64e8e68 <__register_atfork@plt+0xf72d8>
 36c3fdd:	ff 15 a5 4e e2 02    	call   QWORD PTR [rip+0x2e24ea5]        # 64e8e88 <__register_atfork@plt+0xf72f8>
00000000064e8e68  0000000000000008 R_X86_64_RELATIVE                         4426950
00000000064e8e88  0000000000000008 R_X86_64_RELATIVE                         43d5100
```

Generate once on the base. Run the Python probe on both revisions against
those same rows. It copies the slot (6), addend (7), or both in memory.
Each run prints rows, unique arm VAs, calls and zero prefixes, then the
changed columns, distinct slots, distinct addends and validator result.

```sh
mkdir -p work/3912
python3 tools/action_wire_variant_methods_115.py --out work/3912/base
python3 - <<'PY'
import csv
from tools.action_wire_variant_methods_115 import check_arm_classes
with open('work/3912/base/arms.tsv') as f:
    rows = list(csv.reader(f, delimiter='\t'))[1:]
calls = [r for r in rows if r[3] == 'indirect-call']
print(len(rows), len(set(r[2] for r in rows)), len(calls), sum(r[3]=='zero-byte-local-prefix' for r in rows))
for cols in ((), (6,), (7,), (6,7)):
    saved = calls[1].copy()
    for i in cols:
        calls[1][i] = calls[0][i]
    print(cols, *(len(set(r[i] for r in calls)) for i in (6,7)), end=' ')
    try:
        print('accepted', check_arm_classes(rows))
    except ValueError as e:
        print('rejected', e)
    calls[1][:] = saved
PY
```

```text
Base
92 92 20 72
() 20 20 accepted (20, 72, 0)
(6,) 19 20 accepted (20, 72, 0)
(7,) 20 19 accepted (20, 72, 0)
(6, 7) 19 19 accepted (20, 72, 0)
Fixed
92 92 20 72
() 20 20 accepted (20, 72, 0)
(6,) 19 20 rejected unexpected distinct call counts: 19 slots / 20 targets
(7,) 20 19 rejected unexpected distinct call counts: 20 slots / 19 targets
(6, 7) 19 19 rejected unexpected distinct call counts: 19 slots / 19 targets
```

The regenerated inventory compared byte-for-byte equal. The new test
failed all three subcases against the base validator. The 21-call control
also retains exactly 20 distinct slots and addends.

```sh
python3 tools/action_wire_variant_methods_115.py --out work/3912/head
diff -qr work/3912/base work/3912/head
TMPDIR=$PWD/work/3912 python3 -m unittest tests.test_action_wire_variant_methods_115
```

```text
.......
----------------------------------------------------------------------
Ran 7 tests in 0.364s

OK
```

## Limits and next step

The next bounded step is to trace one slot target together with its call arguments and relevant downstream body, starting with tag index `0xd1` / slot `0x64e8e48` / addend `0x442d000`. Do not infer action names from the numeric indices. This packet advances no full-scope component gate and does not claim equivalence.
