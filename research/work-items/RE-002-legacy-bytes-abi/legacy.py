"""Discriminate the bytes cleanup ABI at the TxLegacy RLP reader."""
from contextlib import ExitStack
import json
from pathlib import Path
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

sys.path.insert(0,'research/work-items/RE-002-h1-reader-import')
from reader import SHA, bindings, compare, constant, digest, frames, inspect, read, relocations, slots

HERE=Path(__file__).resolve().parent
A,FIELDS,VRS=0x1431c20,0x14313f0,0x1436430
LOCATIONS=[(0x63f4a88,208,12),(0x63f4aa0,211,22)]
TARGET=read(A,1078,'.text')
DIFF=[954,1031,1033,1039,1041,1046,1047,1049]
cs=Cs(CS_ARCH_X86,CS_MODE_64)
cs.detail=True
assert slots[0x64df950]==A and frames[A]['end']==A+1078
for parent,sites in [(0x22def80,[0x22defe9,0x22df06a]),(0x5ae6250,[0x5ae62bd,0x5ae633e])]:
    insns=cs.disasm(read(parent,frames[parent]['end']-parent,'.text'),parent)
    assert [i.address for i in insns if i.mnemonic=='call' and 'rip' in i.op_str
            and i.address+i.size+i.disp==0x64df950]==sites


def extract(tag,mode):
    folder=Path('work/legacy-115',tag+'-'+mode,'out/release/deps')
    with ExitStack() as stack:
        funcs={}
        for p in sorted(folder.glob('legacy_probe-*.rcgu.o.rcgu.o')):
            elf=ELFFile(stack.enter_context(p.open('rb')))
            for s in elf.get_section_by_name('.symtab').iter_symbols():
                if s['st_size'] and s['st_info']['type']=='STT_FUNC':
                    funcs.setdefault(s.name,[]).append((elf,s))
        name,=[n for n in funcs if 'TxLegacy' in n and '25rlp_decode_with_signature17h' in n]
        (obj,root),=funcs[name]
        code,row=inspect(obj,root,A)
        for index,(_,line,col) in zip([4,6],LOCATIONS):
            section=row['relocations'][index]['symbol']
            _,size,l,c=struct.unpack('<QQII',constant(obj,section))
            ref,=relocations(obj,section)
            assert (l,c)==(line,col) and ref['offset']==0 and ref['kind']==1
            pos=ref['addend']
            path=constant(obj,ref['symbol'])[pos:pos+size]
            assert path.endswith(b'alloy-consensus-2.1.1/src/transaction/legacy.rs')
        result=[(code,dict(row,variant=mode))]
        for index,va in [(1,FIELDS),(2,VRS)]:
            n=row['relocations'][index]['symbol'].removeprefix('.text.')
            (child,sym),=funcs[n]
            body,h=inspect(child,sym,va)
            result.append((body,dict(h,variant=mode)))
        field_edges=result[1][1]['relocations']
        for index,addr in [(0,0x1432d50),(3,0x14503b0),(8,0x161cc70)]:
            n=field_edges[index]['symbol'].removeprefix('.text.')
            (child,sym),=funcs[n]
            body,h=inspect(child,sym,addr)
            result.append((body,dict(h,variant=mode)))
        return result


def build():
    data,rows=bytearray(),[]
    for mode in ('jem','older','newer'):
        results=extract('c',mode)
        assert results==extract('d',mode)
        for body,row in results:
            rows.append(dict(row,source_offset=len(data)))
            data.extend(body)
    return bytes(data),dict(target_sha256=SHA,bodies_sha256=digest(data),records=rows)


def verify(data,report):
    assert report['target_sha256']==SHA and report['bodies_sha256']==digest(data)
    rows=report['records']
    assert [x['start'] for x in rows]==[A,FIELDS,VRS,0x1432d50,0x14503b0,0x161cc70]*3
    assert [x['variant'] for x in rows]==['jem']*6+['older']*6+['newer']*6
    off=0
    for row in rows:
        a=row['start']
        assert row['frame']==frames[a] and row['end']==frames[a]['end']
        assert row['source_offset']==off
        body=data[off:off+row['source_length']]
        off+=len(body)
        target=read(a,row['end']-a,'.text')
        assert digest(body)==row['source_body_sha256'] and digest(target)==row['target_body_sha256']
        if a==0x161cc70 and row['variant']=='newer':
            assert row['extent_mismatch'] and len(body)==225 and len(target)==222
            print(row['variant'],hex(a),len(body),'vs',len(target))
            continue
        if a==FIELDS and row['variant']!='jem':
            assert len(body)==2052 and len(target)==2093 and row['extent_mismatch']
            print(row['variant'],hex(a),len(body),'vs',len(target))
            continue
        refs=row['relocations']
        fields=[{k:r[k] for k in ('offset','symbol','kind','addend')} for r in refs]
        assert bindings(a,target,fields)==refs
        assert all(row[k]==v for k,v in compare(body,target,fields).items())
        print(row['variant'],hex(a),len(body),'raw',row['raw_equal_bytes'],
              'fixed',row['equal_non_relocation_bytes'],row['non_relocation_difference_offsets'])
        if a==FIELDS:
            assert row['raw_equal_bytes']==2033 and row['equal_non_relocation_bytes']==2029
            assert not row['lsda'] and frames[a]['lsda'] is None
            assert refs[6]['offset']==1294 and refs[6]['symbol']=='_rjem_je_malloc'
            assert [int(r.get('relative',r['destination']),16) for r in refs]==[
                0x1432d50,0x64df508,0x1432d50,0x14503b0,0x64df508,0x64df508,0x6355830,
                0x64df508,0x161cc70,0x64df508,0x141e264,0x63f4c90,0x1681e40,0x63f4ca8,0x1681da0,0x141e264]
        if a==A:
            assert [int(r.get('relative',r['destination']),16) for r in refs]==[
                0x64df508,FIELDS,VRS,0x64df508,0x63f4a88,0x1681da0,0x63f4aa0,0x1681e40,0x63f0a50,0x1680cab]
            for addr,line,col in LOCATIONS:
                _,n,l,c=struct.unpack('<QQII',read(addr,24))
                assert (l,c)==(line,col)
                assert read(slots[addr],n).endswith(b'/alloy-consensus/src/transaction/legacy.rs')
            insns=list(cs.disasm(body,A))
            assert [i.address for i in insns if i.mnemonic=='call' and i.op_str=='qword ptr [rax + 0x20]']==[0x1431ff9,0x1432045]
            args=[i for i in insns if i.op_str.startswith('rdi, ') and '[rsp + 0x148]' in i.op_str]
            if row['variant']=='newer':
                assert row['non_relocation_difference_offsets']==DIFF and not row['relocation_qualified']
                assert [(i.address,i.mnemonic) for i in args]==[(0x1431fd9,'mov'),(0x1432025,'mov')]
                continue
            assert [(i.address,i.mnemonic) for i in args]==[(0x1431fd9,'lea'),(0x1432035,'lea')]
            assert row['raw_equal_bytes']==1041 and row['equal_non_relocation_bytes']==1038
            assert len(bytes.fromhex(row['lsda']))==48
        assert row['relocation_qualified'] and not compare(body,target,fields[1:])['relocation_qualified']
        for bad in [read(a+1,len(body),'.text'),bytes([target[0]^1])+target[1:]]:
            assert not compare(body,bad,fields)['relocation_qualified']
        fde=frames[a]['fde']
        eh=read(fde,int.from_bytes(read(fde,4),'little')+4,'.eh_frame')
        assert eh[17+eh[16]:].hex()==row['target_cfi']
        assert bytes.fromhex(row['object_cfi']).rstrip(b'\0')==bytes.fromhex(row['target_cfi']).rstrip(b'\0')
        if row['lsda']:
            assert read(frames[a]['lsda'],len(row['lsda'])//2).hex()==row['lsda']
    assert off==len(data)
    for i in [0,6,12]:
        for ix,j in [(0,3),(3,4),(8,5)]:
            assert rows[i+1]['relocations'][ix]['symbol'].removeprefix('.text.')==rows[i+j]['symbol']
        for j in [1,2]:
            assert rows[i]['relocations'][j]['symbol'].removeprefix('.text.')==rows[i+j]['symbol']


if __name__=='__main__':
    code, doc = HERE/'bodies.bin', HERE/'records.json'
    assert sys.argv[1:] in ([],['--replay'],['--write'])
    if '--replay' in sys.argv:
        b, report=code.read_bytes(),json.loads(doc.read_bytes())
    else:
        b, report=build()
    verify(b,report)
    if '--write' in sys.argv:
        code.write_bytes(b)
        doc.write_text(json.dumps(report,sort_keys=True,indent=1)+'\n')
    else:
        assert code.read_bytes()==b and json.loads(doc.read_bytes())==report
