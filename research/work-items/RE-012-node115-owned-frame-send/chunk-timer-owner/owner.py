"""Static ownership links, reusing sibling ELF authentication and FDE decoder."""
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'write-arbitration'))
from check import body, rel, md

ins = {}
for a,b in [(0x5ab5be0,0x5ab6cdc),(0x5a59590,0x5a59630),
            (0x5a47700,0x5a4778d),(0x5a52490,0x5a52518)]:
    ins.update(body(a,b))

for pc,i in sorted(ins.items()):
    if pc<0x5ab5be0 or any(a<=pc<b for a,b in [
        (0x5ab5d96,0x5ab5dcf),(0x5ab6382,0x5ab63ca),
        (0x5ab6481,0x5ab6565),(0x5ab6661,0x5ab66b2),
        (0x5ab678b,0x5ab67a0),(0x5ab6906,0x5ab6912),
        (0x5ab6a43,0x5ab6ae5)]):
        print(hex(pc),i.bytes.hex(),i.mnemonic+(' '+i.op_str if i.op_str else ''))

for pc,slot,symbol in [(0x5ab64ff,0x64e0848,'5cf2b50'),
                       (0x5ab655f,0x64e1438,'5cf1ee0'),
                       (0x5ab6671,0x64df508,'memcpy@GLIBC_2.14'),
                       (0x5a5249c,0x64dfe40,'5ceafd0')]:
    i = ins[pc]
    assert pc+i.size+i.disp == slot
    row, = [r for r in rel if r.startswith(f'{slot:016x} ')]
    assert symbol in row.split()
    print(row)

for pc,target in [(0x5a595a7,0x5a47700),(0x5a47750,0x5a52490),(0x5ab690d,0x5a52490),
                  (0x5ab6ae0,0x5ab62af)]:
    i = ins[pc]
    assert i.mnemonic == ('jmp' if pc==0x5ab6ae0 else 'call')
    assert i.operands[0].imm == target
    print('edge',hex(pc),hex(target))

base = ins[0x5a595a0].operands[1].imm
assert base == ins[0x5ab6a7a].disp == 0xb8
for pc,field in [(0x5a47704,0x2d8),(0x5a47710,0x2d2),(0x5a47749,0x150)]:
    i = ins[pc]
    assert base+i.disp == field
    if field==0x150:
        assert i.mnemonic=='lea' and field==ins[0x5ab6906].disp
    else:
        assert i.mnemonic=='cmp' and i.operands[1].imm==3
    bad = bytearray(i.bytes)
    bad[i.disp_offset] ^= 1
    assert base+next(md.disasm(bad,pc)).disp != field
    print('field',hex(field),'rejected flipped offset',hex(pc))
assert ins[0x5ab6382].disp == ins[0x5ab5db3].disp == 0x140
assert ins[0x5ab6683].operands[1].imm == 0xd8
assert ins[0x5ab6698].disp == 0x140+0xd8
assert ins[0x5a52494].operands[1].imm==2
assert ins[0x5a52497].op_str=='0x5a524e2'
