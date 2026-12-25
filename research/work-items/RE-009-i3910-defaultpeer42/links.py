"""Compare independent builds, retaining differences outside the observed functions."""
from capture import *
from outside import json

def differences(x,y):
    report={}
    files=[ELFFile(BytesIO(raw))for raw in (x,y)]
    sections=[]
    for a,b in zip(*(f.iter_sections()for f in files),strict=True):
        check(a.name==b.name and a['sh_addr']==b['sh_addr'] and a['sh_flags']==b['sh_flags'],'link layout')
        if a.data()!=b.data():
            report[a.name]=[sha(a.data()),sha(b.data())]
        elif a['sh_flags']&2:
            sections.append([a.name,a['sh_addr'],a['sh_size'],sha(a.data())])
    def ordered(elf):
        seq=[]
        for row in elf.get_section_by_name('.symtab').iter_symbols():
            key=[str(row[k])for k in ('st_value','st_size','st_info','st_other','st_shndx')]
            seq.append(key+[row.name])
        return seq
    aa,bb=[ordered(f)for f in files]
    reordered=[i for i,(a,b)in enumerate(zip(aa,bb,strict=True))if a[:-1]!=b[:-1]]
    renamed=[]
    for a,b in zip(sorted(aa),sorted(bb),strict=True):
        check(a[:-1]==b[:-1],'symbol attributes')
        if a[-1]!=b[-1]:
            renamed.append([a[-1],b[-1]])
    return dict(images=[sha(x),sha(y)],same_allocated=sections,changed=report,symbols=renamed,
                different_attribute_indices=reordered)


if __name__=='__main__':
    a,b=[Path(p).read_bytes()for p in sys.argv[1:]]
    for raw in (a,b):
        doc=linked(raw,u.Object((HERE/'uses.bin').read_bytes()),u.Object((HERE/'compiler.bin').read_bytes()))
        check(canon(doc)==(HERE/'link.json').read_bytes(),'linked evidence')
        print('PASS linked methods, tables, default, GOT',sha(canon(doc)),sha(raw))
    result=differences(a,b)
    print('changed',sorted(result['changed']),'different symbol names',len(result['symbols']))
    print('equal allocated',len(result['same_allocated']))
    print(canon(result).decode(),end='')
