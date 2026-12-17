"""Validate static #115 staking-result caller and local-copy provenance."""
import csv
import hashlib
import struct
import sys
from pathlib import Path
import capstone

sys.path.insert(0, str(Path('tools').resolve()))
from elf_index import sections

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
FDE_SHA = 'bb2dc2ed0f9871d854460d4ea04b8b9c8a7512b91e5b5dd5ee319f20ef566447'
ANCHORS = {
 0x22ed915:('4989fc','mov'), 0x22ed918:('48bd0000000000000080','movabs'),
 0x22ed922:('4c8b36','mov'), 0x22ed925:('410fb69e9a0b0000','movzx'),
 0x22eda32:('0fb6d3','movzx'), 0x22eda35:('488dbc24b0000000','lea'),
 0x22eda3d:('498db6880d0000','lea'), 0x22eda44:('4c89f1','mov'),
 0x22eda47:('ff15f3741f04','call'), 0x22eda4d:('0f108424b0000000','movups'),
 0x22eda55:('0f108c24c0000000','movups'), 0x22eda5d:('0f109424d0000000','movups'),
 0x22eda65:('0f109c24e0000000','movups'), 0x22eda6d:('0f298c2440010000','movaps'),
 0x22eda75:('0f29842430010000','movaps'), 0x22eda7d:('0f299c2460010000','movaps'),
 0x22eda85:('0f29942450010000','movaps'), 0x22eda8d:('4c8bac2430010000','mov'),
 0x22eda95:('488d4501','lea'), 0x22eda99:('4889842428010000','mov'),
 0x22edaa1:('4939c5','cmp'), 0x22edaa4:('0f94c0','sete'),
 0x22edaa7:('8944240c','mov'), 0x22edaab:('0f8480020000','je'),
 0x22edab1:('0f28842430010000','movaps'), 0x22edab9:('0f288c2440010000','movaps'),
 0x22edac1:('0f29442410','movaps'), 0x22edac6:('0f294c2420','movaps'),
 0x22ee106:('4839842450010000','cmp'), 0x22ee10e:('740d','je'),
 0x22ee110:('488dbc2450010000','lea'), 0x22ee118:('e8f35b0100','call'),
 0x3c3f799:('4889bc2480010000','mov'),
 0x3c402ff:('0f288424d0010000','movaps'), 0x3c40307:('0f288c24e0010000','movaps'),
 0x3c4030f:('488b842480010000','mov'), 0x3c40317:('0f114810','movups'),
 0x3c4031b:('0f1100','movups'), 0x3c4031e:('0f28842440010000','movaps'),
 0x3c40326:('0f288c2450010000','movaps'), 0x3c4032e:('0f114020','movups'),
 0x3c40332:('0f114830','movups'), 0x3c40347:('c3','ret'),
}


def check(ok, detail):
    if not ok:
        raise ValueError(detail)


def verify(elf, fde):
    check(hashlib.sha256(elf).hexdigest()==SHA,'ELF digest')
    check(hashlib.sha256(fde).hexdigest()==FDE_SHA,'FDE digest')
    rows=csv.DictReader(fde.decode().splitlines(),delimiter='\t')
    spans={(int(r['start_va'],16),int(r['end_va'],16)) for r in rows if r['section']=='.text'}
    for pair in [(0x22ed900,0x22ee14d),(0x3c3f780,0x3c403f7),(0x2303d10,0x2303d37)]:
        check(pair in spans,f'missing FDE {pair}')
    sec={s['name']:s for s in sections(elf)}
    text=sec['.text']
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
    found={}
    for lo,hi in ((0x22ed900,0x22ee14d),(0x3c3f780,0x3c403f7)):
        off=text['offset']+lo-text['address'];raw=elf[off:off+hi-lo]
        ins=list(md.disasm(raw,lo));check(sum(i.size for i in ins)==len(raw),'incomplete FDE decode')
        found.update({i.address:i for i in ins if i.address in ANCHORS})
    for va,(data,mnemonic) in ANCHORS.items():
        i=found.get(va);check(i is not None and i.bytes.hex()==data and i.mnemonic==mnemonic,f'anchor {va:#x}')
    call=found[0x22eda47];slot=call.address+call.size+call.disp
    check(slot==0x64e4f40,'unexpected indirect call slot')
    rela=sec['.rela.dyn'];data=elf[rela['offset']:rela['offset']+rela['size']]
    def relocation_matches(buf):
        return [(kind,add) for va,kind,add in struct.iter_unpack('<QQq',buf) if va==slot] == [(8,0x3c3f780)]
    check(relocation_matches(data),'unexpected R_X86_64_RELATIVE binding')
    altered=bytearray(call.bytes);altered[-1]^=1
    wrong=list(md.disasm(altered,call.address))
    check(len(wrong)==1 and wrong[0].address+wrong[0].size+wrong[0].disp != slot,
          'slot displacement corruption survived')
    altered_rela=bytearray(data)
    row=next(i for i in range(0,len(data),24) if struct.unpack_from('<Q',data,i)[0]==slot)
    altered_rela[row+16]^=1
    check(not relocation_matches(altered_rela), 'relocation corruption survived')
    for va,target in ((0x22edaab,0x22edd31),(0x22ee10e,0x22ee11d),(0x22ee118,0x2303d10)):
        i=found[va];check(len(i.operands)==1 and i.operands[0].type==capstone.CS_OP_IMM and i.operands[0].imm==target,f'edge {va:#x}')
        altered=bytearray(i.bytes);altered[-1]^=1;bad=list(md.disasm(altered,va))
        check(len(bad)!=1 or not bad[0].operands or bad[0].operands[0].type!=capstone.CS_OP_IMM or bad[0].operands[0].imm!=target,f'corruption {va:#x}')
    for va in sorted(found):
        i=found[va];print(f'{va:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip())
    print(f'PASS {len(ANCHORS)} anchors; slot {slot:#x} R_X86_64_RELATIVE -> 0x3c3f780')
    print('PASS three branch targets and displacement controls; slot and relocation corruption controls')
    print('PASS pinned ELF and three FDE extents')
    print('PASS no captured code executed')

if __name__=='__main__':
    verify(Path('artifacts/node/115/hl-node').read_bytes(),Path('work/index/node-115-fde.tsv').read_bytes())
