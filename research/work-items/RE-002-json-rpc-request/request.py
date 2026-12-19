"""Recover the jsonrpsee Request string reader and its serde_json struct visitor."""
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
TOP, STRUCT, DROP, PEEK = 0x1d78410,0x1f1ce50,0x1daff90,0x1d75420
LOCAL={0x1db9350,0x1d75560,0x1e3dad0,0x1e3dd50,0x1dbe700,0x1d77cf0,
       0x1daeb80,0x1d77b70,DROP,0x1d76fd0,0x1dae2f0,0x1d94f00}
LITERALS={0x5d30e8:b'id',0x5d3369:b'jsonrpc',0x5d3370:b'method',0x5d3376:b'params',
          0x4325c4:b'\x0fmissing field `\xc0\x01`\0',0x43351a:b'\x11duplicate field `\xc0\x01`\0'}
SLOTS={0x6421de8:0x5d337c,0x6420058:0x5c4f180,0x6425ef0:0x2773010,
       0x64229e8:0x4365e0,0x6424458:0x443bc0,0x6424440:0x443bc0}
PARENT=0x2e38640
cs=Cs(CS_ARCH_X86,CS_MODE_64)
call,=[i for i in cs.disasm(read(PARENT,frames[PARENT]['end']-PARENT,'.text'),PARENT)
       if i.address==0x2e38853]
assert call.mnemonic=='call' and call.op_str==hex(TOP)


def constants(elf,others,edges):
    result=[]
    for a in sorted(LITERALS.keys() | SLOTS.keys()):
        name,={r['symbol'] for r in edges if int(r['destination'],16)==a}
        obj=elf
        if a in (0x4325c4,0x43351a):
            obj,=[o for o in others if any(s['st_size'] for s in
                    o.get_section_by_name('.symtab').get_symbol_by_name(name) or [])]
        val=constant(obj,name)
        row=dict(start=a,symbol=name,body=val.hex())
        if a in SLOTS:
            sec=obj.get_section_by_name(name)
            if sec is None:
                sym,=obj.get_section_by_name('.symtab').get_symbol_by_name(name)
                sec=obj.get_section(sym['st_shndx'])
            ref,=relocations(obj,sec.name)
            row.update(ref=ref,destination=slots[a+ref['offset']])
            if a==0x6421de8:
                row.update(message=constant(obj,ref['symbol']).decode())
            if len(val)==24:
                data=constant(obj,ref['symbol'])
                begin=ref['addend']
                row.update(path=data[begin:begin+int.from_bytes(val[8:16],'little')].decode())
        result.append(row)
    return result


def extract(tag,mode):
    folder=Path('work/request-115',tag+'-'+mode,'out/release/deps')
    paths=sorted(folder.glob('content-*.content.*-cgu.*.rcgu.o'))
    with ExitStack() as stack:
        objects=[ELFFile(stack.enter_context(p.open('rb'))) for p in paths]
        elf, *others=objects
        funcs={s.name:s for s in elf.get_section_by_name('.symtab').iter_symbols()
               if s['st_size'] and s['st_info']['type']=='STT_FUNC'}
        root,=[s for n,s in funcs.items() if n.startswith('_ZN10serde_json2de8from_str17h')
               and s['st_size']==367]
        code,top=inspect(elf,root,TOP)
        field=top['relocations'][0]['symbol']
        assert 'deserialize_struct' in field
        child,visitor=inspect(elf,funcs[field],STRUCT)
        found=[(code,dict(top,variant=mode)),(child,dict(visitor,variant=mode))]
        if mode=='full':
            edges=visitor['relocations']
            visitor_data=constants(elf,others,edges)
            found[1][1]['constants']=visitor_data
            for a in sorted(LOCAL|{PEEK}):
                label,={r['symbol'].removeprefix('.text.') for r in edges
                        if int(r['destination'],16)==a}
                body,h=inspect(elf,funcs[label],a)
                found.append((body,dict(h,variant=mode)))
        return found


def build():
    blob,rows=bytearray(),[]
    for mode in ('full','few','depth'):
        found=extract('a',mode)
        assert found==extract('b',mode)
        for code,row in found:
            rows.append(dict(row,source_offset=len(blob)))
            blob.extend(code)
    return bytes(blob),dict(target_sha256=SHA,bodies_sha256=digest(blob),records=rows)


def verify_constants(row):
    assert {x['start'] for x in row['constants']}==LITERALS.keys() | SLOTS.keys()
    for item in row['constants']:
        a=item['start']
        val=bytes.fromhex(item['body'])
        assert {item['symbol']}=={r['symbol'] for r in row['relocations'] if r['destination']==hex(a)}
        actual=read(a,len(val))
        if a in LITERALS:
            assert actual==val==LITERALS[a]
            continue
        ref=item['ref']
        assert ref['kind']==1 and ref['offset']==(24 if len(val)==32 else 0)
        dest=slots[a+ref['offset']]
        assert SLOTS[a]==dest==item['destination']
        if len(val)==24:
            _,n,line,col=struct.unpack('<QQII',actual)
            assert val[:8]==actual[:8] and val[16:]==actual[16:]
            obj=item['path']
            assert int.from_bytes(val[8:16],'little')==len(obj)
            assert obj.split('serde_json-1.0.152/')[1]==read(dest,n).decode().split('serde_json/')[1]
            assert (line,col)=={0x64229e8:(570,9),0x6424440:(1838,17),0x6424458:(1849,17)}[a]
        else:
            assert val==actual
            if a==0x6421de8:
                assert item['message'].encode()==read(dest,30)==b'struct Request with 4 elements'
            else:
                assert dest in frames and 'Expected' in ref['symbol']


def verify(data,report):
    assert report['target_sha256']==SHA and report['bodies_sha256']==digest(data)
    rows=report['records']
    assert [r['start'] for r in rows]==[TOP,STRUCT]+sorted(LOCAL|{PEEK})+[TOP,STRUCT]*2
    assert [r['variant'] for r in rows]==['full']*15+['few']*2+['depth']*2
    assert [r['source_length'] for r in rows[-4:]]==[367,4896,367,4916]
    assert rows[2]['source_length']==207 and frames[PEEK]['end']==PEEK+102
    off=0
    for row in rows:
        a=row['start']
        assert row['source_offset']==off and row['frame']==frames[a] and row['end']==frames[a]['end']
        source=data[off:off+row['source_length']]
        off+=len(source)
        target=read(a,row['end']-a,'.text')
        assert digest(source)==row['source_body_sha256'] and digest(target)==row['target_body_sha256']
        if len(source)!=len(target):
            assert row['extent_mismatch'] and a in (STRUCT,PEEK)
            print(row['variant'],hex(a),len(source),'vs',len(target))
            continue
        refs=row['relocations']
        fields=[{k:r[k] for k in ('offset','kind','symbol','addend')} for r in refs]
        assert bindings(a,target,fields)==refs
        result=compare(source,target,refs)
        assert all(row[k]==v for k,v in result.items())
        print(row['variant'],hex(a),len(source),'raw',row['raw_equal_bytes'],
              'fixed',row['equal_non_relocation_bytes'])
        if row['variant']=='depth':
            assert row['equal_non_relocation_bytes']==227 and row['non_relocation_difference_offsets'][0]==68
            continue
        assert row['relocation_qualified'] and not compare(source,target,refs[1:])['relocation_qualified']
        for bad in [read(a+1,len(source),'.text'),bytes([target[0]^1])+target[1:]]:
            assert not compare(source,bad,refs)['relocation_qualified']
        fde=frames[a]['fde']
        eh=read(fde,int.from_bytes(read(fde,4),'little')+4,'.eh_frame')
        assert eh[17+eh[16]:].hex()==row['target_cfi']
        assert bytes.fromhex(row['object_cfi']).rstrip(b'\0')==bytes.fromhex(row['target_cfi']).rstrip(b'\0')
        if row['lsda']:
            assert read(frames[a]['lsda'],len(row['lsda'])//2).hex()==row['lsda']
    assert off==len(data)
    top,visitor=rows[:2]
    assert [(r['raw_equal_bytes'],r['equal_non_relocation_bytes'],len(r['lsda'])//2)
            for r in rows[:2]]==[(338,335,40),(4494,4472,240)]
    assert [int(r.get('relative',r['destination']),16) for r in top['relocations']]==[
        STRUCT,PEEK,DROP,0x635de30,DROP,0x1680cab,0x635de30,0x63f0a50]
    assert visitor['symbol']==top['relocations'][0]['symbol']
    for h in rows[2:15]:
        assert h['symbol'] in {r['symbol'].removeprefix('.text.') for r in visitor['relocations']
                               if int(r['destination'],16)==h['start']}
    drop=next(r for r in rows if r['start']==DROP)
    assert 'jsonrpsee_types..request..Request' in drop['symbol']
    assert all(top['relocations'][i]['symbol']=='.text.'+drop['symbol'] for i in [2,4])
    verify_constants(visitor)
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
