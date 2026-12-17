"""Check the #115 ring-backed input delivered to the staking call."""
import csv
import hashlib
import struct
import sys
from pathlib import Path
import capstone

sys.path.insert(0, str(Path('tools').resolve()))
from elf_index import sections

SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
FDE_SHA='bb2dc2ed0f9871d854460d4ea04b8b9c8a7512b91e5b5dd5ee319f20ef566447'
ANCHORS={
 0x22ed918:('48bd0000000000000080','movabs'),
 0x22ed922:('4c8b36','mov'), 0x22ed92d:('4183be8000000001','cmp'),
 0x22ed935:('0f859b000000','jne'), 0x22ed93b:('498b8e88000000','mov'),
 0x22ed942:('48898c24b0000000','mov'), 0x22ed94a:('4d8bbe90050000','mov'),
 0x22ed951:('4939ef','cmp'), 0x22ed954:('0f8581000000','jne'),
 0x22ed9d6:('4531c0','xor'), 0x22ed9d9:('eb57','jmp'),
 0x22ed9db:('498dbe90050000','lea'), 0x22ed9e2:('488db424b0000000','lea'),
 0x22ed9ea:('e8f16d2602','call'), 0x22ed9ef:('4531c0','xor'),
 0x22ed9f2:('a801','test'), 0x22ed9f4:('753c','jne'),
 0x22ed9f6:('493b96a8050000','cmp'), 0x22ed9fd:('7333','jae'),
 0x22ed9ff:('490396a0050000','add'), 0x22eda06:('31c0','xor'),
 0x22eda08:('4c39fa','cmp'), 0x22eda0b:('490f43c7','cmovae'),
 0x22eda0f:('4829c2','sub'), 0x22eda12:('498b8698050000','mov'),
 0x22eda19:('48c1e204','shl'), 0x22eda1d:('4801d0','add'),
 0x22eda20:('4883c008','add'), 0x22eda24:('eb03','jmp'),
 0x22eda29:('4c8b08','mov'), 0x22eda2c:('41b801000000','mov'),
 0x22eda32:('0fb6d3','movzx'), 0x22eda35:('488dbc24b0000000','lea'),
 0x22eda3d:('498db6880d0000','lea'), 0x22eda44:('4c89f1','mov'),
 0x22eda47:('ff15f3741f04','call'),
 0x3c3f7bc:('4c898424a8010000','mov'), 0x3c3f7c4:('4c898c24b0010000','mov'),
 0x3c3f903:('488d8424a8010000','lea'), 0x3c3f90b:('48898424a8000000','mov'),
 0x3c3f930:('488d9424a0000000','lea'), 0x3c3f938:('e8e3c95e00','call'),
}
EDGES={0x22ed935:0x22ed9d6,0x22ed954:0x22ed9db,0x22ed9d9:0x22eda32,
       0x22ed9ea:0x45547e0,0x22ed9f4:0x22eda32,0x22ed9fd:0x22eda32,
       0x22eda24:0x22eda29,0x3c3f938:0x422c320}

def check(ok,detail):
    if not ok:raise ValueError(detail)

def verify(elf,fde):
    check(hashlib.sha256(elf).hexdigest()==SHA,'ELF digest')
    check(hashlib.sha256(fde).hexdigest()==FDE_SHA,'FDE digest')
    rows=csv.DictReader(fde.decode().splitlines(),delimiter='\t')
    spans={(int(r['start_va'],16),int(r['end_va'],16)) for r in rows if r['section']=='.text'}
    for pair in [(0x22ed900,0x22ee14d),(0x3c3f780,0x3c403f7),(0x45547e0,0x4554901),(0x422c320,0x422c95f)]:
        check(pair in spans,f'FDE {pair}')
    sec={x['name']:x for x in sections(elf)};text=sec['.text']
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
    found={}
    for lo,hi in ((0x22ed900,0x22ee14d),(0x3c3f780,0x3c403f7)):
        off=text['offset']+lo-text['address'];raw=elf[off:off+hi-lo];ins=list(md.disasm(raw,lo))
        check(sum(i.size for i in ins)==len(raw),f'incomplete decode {lo:#x}')
        found.update({i.address:i for i in ins if i.address in ANCHORS})
    for va,(raw,mnemonic) in ANCHORS.items():
        i=found.get(va);check(i is not None and i.bytes.hex()==raw and i.mnemonic==mnemonic,f'anchor {va:#x}')
    for va,target in EDGES.items():
        i=found[va];check(len(i.operands)==1 and i.operands[0].type==capstone.CS_OP_IMM and i.operands[0].imm==target,f'edge {va:#x}')
        bad=bytearray(i.bytes);bad[-1]^=1;changed=list(md.disasm(bad,va))
        check(len(changed)!=1 or not changed[0].operands or changed[0].operands[0].type!=capstone.CS_OP_IMM or changed[0].operands[0].imm!=target,f'control {va:#x}')
    indirect=found[0x22eda47];slot=indirect.address+indirect.size+indirect.disp
    check(slot==0x64e4f40,'indirect slot')
    rela=sec['.rela.dyn'];raw=elf[rela['offset']:rela['offset']+rela['size']]
    check([(kind,add) for va,kind,add in struct.iter_unpack('<QQq',raw) if va==slot]==[(8,0x3c3f780)],'slot relocation')
    for va in sorted(found):
        i=found[va];print(f'{va:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip())
    print(f'PASS {len(ANCHORS)} anchors, {len(EDGES)} direct targets and independent displacement controls')
    print('PASS indirect slot 0x64e4f40 R_X86_64_RELATIVE -> 0x3c3f780')
    print('PASS authenticated target and four unwind extents; no captured code executed')

if __name__=='__main__':
    verify(Path('artifacts/node/115/hl-node').read_bytes(),Path('work/index/node-115-fde.tsv').read_bytes())
