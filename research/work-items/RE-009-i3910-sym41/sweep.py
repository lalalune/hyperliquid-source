"""Reduced, fixed cohort of additional ordinary links for order tests."""
import sys
from struct import unpack_from
from pathlib import Path
from io import BytesIO
from elftools.elf.elffile import ELFFile
from capture import sections,mask,sha,check

def extract(folder,link):
    source=sections(folder)
    elf=ELFFile(BytesIO(link.read_bytes()))
    syms={s.name:s['st_value']for s in elf.get_section_by_name('.symtab').iter_symbols() if s['st_size']}
    text=elf.get_section_by_name('.text')
    data=text.data()
    names=sorted(k for k,v in source.items() if v['role']=='9visit_seq')
    check(len(names)==12 and len({source[k]['unit']for k in names})==1,'single object')
    check(names==sorted(names,key=lambda k:source[k]['index'])==sorted(names,key=syms.get),'legacy sort order')
    table=[]
    for key,r in source.items():
        p=syms[key]
        n=len(r['raw'])
        j=p-text['sh_addr']
        code=data[j:j+n]
        check(r['raw']==mask(code,r['fields']),'opcodes')
        edges=[]
        for k,(kind,addend,symbol)in r['fields'].items():
            if '9visit_seq' not in symbol:
                continue
            q=syms[symbol]
            check(q==p+k+4+unpack_from('<i',code,k)[0] and kind==4 and addend==-4,'linked')
            edges.append((k,names.index(symbol),q))
        if not edges:
            continue
        (u,i,a),(v,h,b)=sorted(edges)
        aa,bb=source[names[i]],source[names[h]]
        check(aa['raw']==bb['raw'] and aa['fields']==bb['fields'],'pair')
        table.append((n,u,v,i,h,a,b,sha(r['raw']),sha(aa['raw'])))
    check(sorted(row[0]for row in table)==[1903,1906,1975,2038,2066,2236],'six roles')
    return sorted(table),[k.split('17h')[-1].split('E')[0]for k in names]

if __name__=='__main__':
    data,names=extract(*map(Path,sys.argv[1:3]))
    print(sys.argv[3],''.join(str(int(a>b))for n,u,v,i,h,a,b,ps,cs in data),
          ','.join(names),' '.join(','.join(map(str,row))for row in data))
