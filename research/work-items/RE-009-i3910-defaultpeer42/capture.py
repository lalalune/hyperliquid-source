"""Decode the independent one-unit Rust objects and their ordinary linked PIE."""
from io import BytesIO
import sys
from outside import HERE,sha,check,canon,one,ELFFile,Path,i32,iter_unpack
sys.path.insert(0,'tools')
import unwind_compare_115 as u

CODE=[3,6,8,10,12,14,18,21,24,25,27]
STATIC='Bytecode11default_ref7DEFAULT'


def mask(b,positions):
    b=bytearray(b)
    for k in positions:
        b[k:k+4]=bytes(4)
    return bytes(b)


def linked(raw,obj,defs):
    elf=ELFFile(BytesIO(raw))
    syms={s.name:(s['st_value'],s['st_size'])for s in elf.get_section_by_name('.symtab').iter_symbols()}
    rel={p:v for p,info,v in iter_unpack('<QQq',elf.get_section_by_name('.rela.dyn').data())if info==8}
    def get(sec,p,n):
        s=elf.get_section_by_name(sec)
        at=p-s['sh_addr']
        check(0<=at<=s['sh_size']-n,'section bounds')
        return s.data()[at:at+n]
    name=one((k for k in syms if STATIC in k),'shared default')
    cell,n=syms[name]
    si=one((z for sym,kind,z,off,size in defs.syms if sym and defs.text(sym)==name and z and off==0 and size==n),'definition')
    initial=get('.data',cell,n)
    check(initial==defs.section(si) and len(initial)==16,'static image')
    functions={}
    for names,idx,off,size in obj.functions():
        if idx not in CODE:
            continue
        symbol,=names
        q,n=syms[symbol]
        check(off==0 and n==size==len(obj.section(idx)),'complete function')
        sites=obj.relocations(idx)
        code=get('.text',q,n)
        check(mask(code,sites)==obj.section(idx),'linker opcode change '+str(idx))
        fields={k:q+k+4+i32(code,k)for k in sites}
        functions[idx]=dict(name=symbol,q=q,n=n,unlinked=sha(obj.section(idx)),linked=sha(code),fields=fields)
    check(sorted(functions)==CODE,'all methods')
    def ref(section,k):
        return functions[section]['fields'][k]
    for sec,k,other in [(21,1047,10),(21,1093,10),(12,12,3),(3,404,8),(3,517,18)]:
        check(ref(sec,k)==functions[other]['q'],'ordinary direct link')
    slots={ref(sec,k)for sec,k in [(21,685),(21,796),(10,3)]}
    got,=slots
    check(rel[got]==cell,'common GOT')
    tables=[]
    for owner,k,idx,indices in ((10,51,32,[(24,12),(32,3)]),(8,48,36,[(24,14),(32,6)]),
                                (3,35,29,[(0,25),(24,27),(32,24)])):
        pos=ref(owner,k)
        check(get('.data.rel.ro',pos,40)==obj.section(idx),'table data')
        for x,t in indices:
            kind,symbol,add=obj.relocations(idx)[x]
            check(kind==1 and add==0 and obj.syms[symbol][2]==t and
                  rel[pos+x]==functions[t]['q'],'table reference')
        tables.append([idx,pos,[[j,rel[pos+j]]for j in obj.relocations(idx)]])
    check(ref(25,22)==ref(3,35) and ref(6,51)==ref(14,51)==ref(3,375) and
          ref(8,55)==ref(10,58) and ref(8,64)==ref(10,67),'shared local references')
    return dict(name=name,static_section=si,initial=initial.hex(),got=got,cell=cell,functions=functions,
                tables=tables,compiler=elf.get_section_by_name('.comment').data().decode().strip('\0').split('\0'))


def capture(folder,record):
    files=[next(sorted((folder/'obj').glob('*.'+key+'-*.o'))) for key in ('uses','revm_bytecode')]
    uses,defs=[p.read_bytes()for p in files]
    for filename,blob in zip(('uses.bin','compiler.bin'),(uses,defs)):
        check((HERE/filename).read_bytes()==blob,'changed object '+filename)
    data=(folder/'target/release/revm_bytecode_default_probe').read_bytes()
    material=canon(linked(data,u.Object(uses),u.Object(defs)))
    if record:
        (HERE/'link.json').write_bytes(material)
    else:
        check((HERE/'link.json').read_bytes()==material,'changed linked observations')
    print('PASS ordinary PIE observations',sha(material),'image',sha(data))


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--record'],'usage')
    capture(Path(sys.argv[1]),len(sys.argv)==3)
