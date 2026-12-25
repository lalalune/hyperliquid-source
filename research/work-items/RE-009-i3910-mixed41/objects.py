"""Extract compiler objects without access to the node, an address map or a placement record."""
from collections import defaultdict
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from struct import unpack_from
import json
import re
import sys

from elftools.elf.elffile import ELFFile


def check(ok,msg):
    if not ok:
        raise ValueError(msg)


def one(items,msg):
    items=list(items)
    check(len(items)==1,msg+' '+str(len(items)))
    return items[0]


def sha(b):
    return sha256(b).hexdigest()


def canon(o):
    return (json.dumps(o,sort_keys=True,indent=1)+'\n').encode()


def load(path):
    return ELFFile(BytesIO(path.read_bytes()))


def get(e,a,n):
    s=one((s for s in e.iter_sections()if s['sh_addr'] and s['sh_addr']<=a<=s['sh_addr']+s['sh_size']-n
           and s['sh_type']!='SHT_NOBITS'),'file address')
    lo=a-s['sh_addr']
    return s.data()[lo:lo+n]


def stage(path):
    e=load(path)
    syms=e.get_section_by_name('.symtab')
    sym=one((x for x in syms.iter_symbols()if '_ZN42_$LT$$RF$T$u20$as$u20$core..fmt..Debug$GT$3fmt'
             in x.name and x['st_size']==47),'Debug reference')
    addr=sym['st_value']
    code=get(e,addr,47)
    result=dict(symbol=sym.name,code=code.hex(),start=addr)
    if path.name=='one':
        check(bytes.fromhex('48630481')in code,'relative control')
        return result
    tables=[]
    for k in (12,23):
        check(code[k-3:k]==b'\x48\x8d\x0d','table load')
        tables.append(addr+k+4+unpack_from('<i',code,k)[0])
    lens=get(e,tables[0],48)
    ptrs=get(e,tables[1],48)
    sizes=unpack_from('<6Q',lens)
    dyn={r['r_offset']:r['r_addend'] for r in e.get_section_by_name('.rela.dyn').iter_relocations()
         if r['r_info_type']==8}
    values=[dyn[tables[1]+8*j] for j in range(6)]
    return dict(**result,tables=tables,constant=lens.hex(),slots=ptrs.hex(),addends=values,
                texts=[get(e,p,n).decode()for p,n in zip(values,sizes)])


def control(path):
    e=load(path)
    code=e.get_section_by_name('.text.stage_debug').data()
    data=e.get_section_by_name('.rodata..Lswitch.table.stage_debug').data()
    return dict(code=code.hex(),constant=data.hex())


class Objects:
    def __init__(self,paths):
        self.objects=[]
        self.names=defaultdict(list)
        for path in paths:
            e=load(path)
            syms=e.get_section_by_name('.symtab')
            if syms is None:
                continue
            relocs={s['sh_info']:s for s in e.iter_sections() if s['sh_type']=='SHT_RELA'}
            for x in syms.iter_symbols():
                if x.name and isinstance(x['st_shndx'],int) and x['st_size']:
                    self.names[x.name].append((e,syms,relocs,x))
            self.objects.append(e)

    def read(self,name):
        e,syms,relocs,x=one(self.names[name],'symbol '+name)
        sec=x['st_shndx']
        a=x['st_value']
        n=x['st_size']
        code=e.get_section(sec).data()[a:a+n]
        check(len(code)==n,'symbol size')
        fields={}
        if sec in relocs:
            for r in relocs[sec].iter_relocations():
                k=r['r_offset']-a
                if 0<=k<n:
                    target=syms.get_symbol(r['r_info_sym'])
                    fields[k]=[r['r_info_type'],r['r_addend'],target.name]
        return code,fields

    def capture(self):
        name=one((n for n in self.names if 'bridge_producer_consumer6helper17h' in n),'bridge')
        code,fields=self.read(name)
        items={}
        for k in (668,675,693,700):
            tag=fields[k][2]
            b,others=self.read(tag)
            result=dict(data=b.hex(),fields=others)
            if others:
                addr=others[0]
                path,rest=self.read(addr[2])
                check(addr[:2]==[1,0] and not rest,'path relocation')
                result['path']=path.decode()
            items[k]=result
        functions={}
        for k in (324,360,632,686):
            tag=fields[k][2]
            body,links=self.read(tag)
            blobs={}
            for off,(_,_,sym)in links.items():
                if sym.startswith('anon.'):
                    b,r=self.read(sym)
                    blobs[off]=dict(data=b.hex(),fields=r)
            functions[k]=dict(code=body.hex(),fields=links,anonymous=blobs)
        return dict(symbol=name,code=code.hex(),fields=fields,items=items,functions=functions)


def collect(dir):
    result={key:stage(dir/'target/release'/key)for key in ('one','two')}
    result['direct']=control(dir/'stage.o')
    objs=Objects(sorted((dir/'objects').glob('*.o')))
    result['bridge']=objs.capture()
    return result


def comparable(obj):
    # Cargo hashes the absolute remap path into rustc metadata. Preserve every code and data
    # byte, field position, named symbol prefix, sharing relationship and anonymous value.
    ids={}
    def token(m):
        tag=m.group(0)
        return 'ID'+str(ids.setdefault(tag,len(ids)))
    masked=re.sub(r'anon\.[0-9a-f]{32}\.\d+|17h[0-9a-f]{16}E|\.llvm\.\d+',token,canon(json.loads(canon(obj))).decode())
    return masked.encode()


if __name__=='__main__':
    obj=collect(Path(sys.argv[1]))
    b=canon(obj)
    if sys.argv[2:]==['--record']:
        (Path(sys.argv[1])/'compiler-objects.json').write_bytes(b)
    else:
        check(not sys.argv[2:] and comparable(obj)==comparable(json.loads(
              Path(__file__).with_name('compiler-objects.json').read_bytes())),
              'fresh build mismatch')
    print('PASS',sha(b),[(k,len(bytes.fromhex(row['code'])))for k,row in obj.items()])
