"""Decode real post-ThinLTO ELF objects and their links. No node inputs."""
import hashlib
from io import BytesIO
import json
from pathlib import Path
import re
import subprocess
from struct import unpack_from
import sys
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE
from order import check


def sha(b):
    return hashlib.sha256(b).hexdigest()


def canon(obj):
    return (json.dumps(obj,sort_keys=True,indent=1)+'\n').encode()


def only(items,tag):
    vals=list(items)
    check(len(vals)==1,tag+' '+str(len(vals)))
    return vals[0]


def mask(b,keys):
    buf=bytearray(b)
    for k in keys:
        buf[int(k):int(k)+4]=bytes(4)
    return bytes(buf)


def sections(folder):
    result={}
    for idx,path in enumerate(sorted(folder.glob('*.o'))):
        elf=ELFFile(BytesIO(path.read_bytes()))
        syms=elf.get_section_by_name('.symtab')
        rels={s['sh_info']:s for s in elf.iter_sections() if s['sh_type']=='SHT_RELA'}
        if syms is None:
            continue
        for sym in syms.iter_symbols():
            name=sym.name
            role=next((role for role in ('9visit_seq','9any_inner','6custom') if role in name),None)
            if role is None or sym['st_info']['type']!='STT_FUNC' or not sym['st_size']:
                continue
            section=sym['st_shndx']
            if role=='6custom' and ('rmp_serde' not in name or sym['st_size']!=154):
                continue
            data=elf.get_section(section).data()
            check(not sym['st_value'] and sym['st_size']==len(data),'single section')
            entries={}
            for r in rels[section].iter_relocations():
                target=syms.get_symbol(r['r_info_sym'])
                symbol=target.name or elf.get_section(target['st_shndx']).name
                entries[r['r_offset']]=[r['r_info_type'],r['r_addend'],symbol]
            check(data==mask(data,entries),'zero source words')
            check(name not in result,'multiple symbols')
            result[name]=dict(role=role,unit=idx,index=section,raw=data,fields=entries)
    return result


def load(path):
    raw=path.read_bytes()
    e=ELFFile(BytesIO(raw))
    text=e.get_section_by_name('.text')
    body=text.data()
    def get(q,n):
        off=q-text['sh_addr']
        check(0<=off<=len(body)-n,'linked range')
        return body[off:off+n]
    names={}
    for s in e.get_section_by_name('.symtab').iter_symbols():
        if s['st_info']['type']=='STT_FUNC' and s['st_size']:
            names[s.name]=[s['st_value'],s['st_size']]
    frames={f['initial_location']:f for f in e.get_dwarf_info().EH_CFI_entries()if isinstance(f,FDE)}
    return names,get,frames,e.get_section_by_name('.comment').data().decode().strip('\0').split('\0')


def cfi(f):
    rows=[]
    for r in f.get_decoded().table:
        rule=r['cfa']
        rows.append([r['pc']-f['initial_location'],rule.reg,rule.offset,
                     [[k,v.type,v.arg]for k,v in r.items()if isinstance(k,int)]])
    return rows


def contents(source):
    return dict(code=source['raw'].hex(),fields=source['fields'],unit=source['unit'],index=source['index'])


def profile(sources,path,full=False):
    names,get,frames,tool=load(path)
    linked={}
    order=[]
    families=[]
    for symbol,r in sources.items():
        q,n=names[symbol]
        code=get(q,n)
        fields=r['fields']
        check(n==len(r['raw']) and q in frames and frames[q]['address_range']==n,'linked extent')
        check(r['raw']==mask(code,fields),'linker changed opcodes '+symbol)
        edges=[]
        for k,(kind,add,name) in fields.items():
            if '9visit_seq' not in name:
                continue
            check(kind==4 and add==-4 and code[k-1]==0xe8,'PLT32')
            dest=q+k+4+unpack_from('<i',code,k)[0]
            check(dest==names[name][0] and name in sources,'linked symbol mismatch')
            edges.append([k,dest,name])
        linked[symbol]=dict(q=q,n=n,edges=sorted(edges),code=code,fields=fields)
        if r['role']=='9visit_seq':
            order.append([q,symbol,r['index'],r['unit']])
    check(len(order)==12,'six distinct visitor pairs')
    roles={}
    for symbol,r in linked.items():
        if not r['edges']:
            continue
        check(len(r['edges'])==2,'two sequence calls')
        first,second=r['edges']
        child=sources[first[2]]
        other=sources[second[2]]
        check(child['raw']==other['raw'] and child['fields']==other['fields'],'source aliases')
        check(cfi(frames[first[1]])==cfi(frames[second[1]]),'linked unwind')
        def resolved(edge):
            dst=edge[1]
            b=linked[edge[2]]['code']
            return [dst+k+4+unpack_from('<i',b,k)[0] for k in child['fields']]
        check(resolved(first)==resolved(second),'resolved destinations')
        par_n=r['n']
        if par_n in (2065,2066,2235,2236):
            tag='bytes' if par_n<=2066 else 'hex'
            if not symbol.startswith('_ZN'):
                check(('ByteVisitor'if tag=='bytes'else'HrVisitor') in symbol and
                      '9SeqAccess'in first[2] and '15SeqDeserializer'in second[2],'concrete roles')
            roles[tag]=dict(parent=r['q'],length=par_n,edge_offsets=[first[0],second[0]],
                 addresses=[first[1],second[1]],sections=[child['index'],other['index']],
                 code=sha(child['raw']),parent_code=sha(sources[symbol]['raw']),
                 targets=resolved(first),unwind=cfi(frames[first[1]]))
            if full:
                roles[tag].update(symbol=symbol,parent_source=contents(sources[symbol]),
                    children=[first[2],second[2]],child_source=contents(child),
                    second_source=contents(other),caller_unwind=cfi(frames[r['q']]))
        families.append([par_n,first[0],second[0],first[1],second[1],child['index'],other['index']])
    check(len(families)==6 and set(roles)=={'bytes','hex'},'all roots')
    bits=''.join(str(int(roles[k]['addresses'][0]>roles[k]['addresses'][1]))for k in ('bytes','hex'))
    order.sort()
    by_sec=sorted(order,key=lambda x:(x[3],x[2]))
    result=dict(order=bits,roles=roles,families=sorted(families),original_order=order==by_sec,
                names_sorted=[x[1]for x in by_sec]==sorted(x[1]for x in order),
                units=len(set(x[3]for x in order)))
    if full:
        result['linker']=tool
        result['visitors']=order
        result['custom']=[contents(x)for x in sources.values()if x['role']=='6custom']
    return result


def capture(base):
    out={}
    for k in ('control','typed','legacy',*[f'legacy{n}'for n in range(8)]):
        obj=sections(base/k)
        out[k]=profile(obj,base/(k+'.pie'),full=k in ('typed','control'))
        if k=='typed':
            for tag in ('00','01','10','11'):
                out[tag]=profile(obj,base/(tag+'.pie'))
                check(out[tag]['order']==tag,'wrong order')
    return out


if __name__=='__main__':
    root=Path(sys.argv[1])
    out=capture(root)
    blob=canon(out)
    for k,r in out.items():
        print(k,r['order'],r['original_order'],r['names_sorted'],r['units'],
              [(x['length'],x['edge_offsets'],x['sections'])for x in r['roles'].values()])
    if sys.argv[2:]==['--record']:
        (root/'objects.json').write_bytes(blob)
    else:
        check(not sys.argv[2:] and blob==Path(__file__).with_name('objects.json').read_bytes(),'fresh capture')
    print('PASS',sha(blob))
