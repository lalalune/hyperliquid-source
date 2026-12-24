import sys,io,glob
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
node=open('artifacts/node/115/hl-node','rb').read()
from elftools.elf.elffile import ELFFile as E
ne=E(open('artifacts/node/115/hl-node','rb'))
def off(va):
    for s in ne.iter_segments():
        if s['p_type']=='PT_LOAD' and s['p_vaddr']<=va<s['p_vaddr']+s['p_filesz']:
            return va-s['p_vaddr']+s['p_offset']
start=int(sys.argv[1],16); size=int(sys.argv[2]); objs=sys.argv[3:]
tb=node[off(start):off(start)+size]
for p in objs:
    e=ELFFile(open(p,'rb'))
    secs=list(e.iter_sections())
    for s in e.get_section_by_name('.symtab').iter_symbols():
        if s['st_info']['type']!='STT_FUNC' or not s['st_size']: continue
        sz=s['st_size']
        if abs(sz-size)>int(64): continue
        sec=e.get_section(s['st_shndx']); data=sec.data()[s['st_value']:s['st_value']+sz]
        mask=set()
        for rs in secs:
            if isinstance(rs,RelocationSection) and rs['sh_info']==s['st_shndx']:
                for r in rs.iter_relocations():
                    o=r['r_offset']-s['st_value']
                    mask.update(range(o,o+4))
        if sz==size:
            diff=[i for i in range(sz) if i not in mask and data[i]!=tb[i]]
            print('SAME-SIZE',p.split('/')[-1],s.name[:90],'masked',len(mask),'diff',len(diff),'first',diff[:5])
        else:
            print('size',sz,p.split('/')[-1],s.name[:90])
