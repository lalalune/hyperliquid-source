"""The recursive serde_json::Value string reader, with feature and CGU controls."""
import json
from pathlib import Path
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

sys.path.insert(0,'research/work-items/RE-002-h1-reader-import')
from reader import SHA, bindings, compare, digest, frames, inspect, read, text

HERE = Path(__file__).resolve().parent
A = 0x15768d0
CHILD = 0x157d160
VARIANTS = ['full','depth','order','raw','split','later','early']
TARGET = read(A,frames[A]['end']-A,'.text')
assert len(TARGET)==362
cs=Cs(CS_ARCH_X86,CS_MODE_64)
for start,site in [(0x15714a0,0x1571e5a),(CHILD,0x157e04c),(0x157e4d0,0x157e6d3)]:
    call, = [i for i in cs.disasm(read(start,frames[start]['end']-start,'.text'),start)
             if i.address==site]
    assert call.mnemonic=='call' and call.op_str==hex(A)


def extract(tag,variant):
    directory=Path('work/value-115',tag+'-'+variant)
    paths = sorted((directory/'out/release/deps').glob('content-*.deps_content-*.rcgu.o.rcgu.o'))
    assert len(paths)==(2 if variant=='split' else 1)
    candidates=[]
    values=[]
    for path in paths:
        with path.open('rb') as f:
            elf=ELFFile(f)
            funcs={s.name:s for s in elf.get_section_by_name('.symtab').iter_symbols()
                   if s['st_size'] and s['st_info']['type']=='STT_FUNC'}
            for n,s in funcs.items():
                if 'value..Value$GT$11deserialize' in n:
                    values.append(s['st_size'])
                if not n.startswith('_ZN10serde_json2de8from_str17h'):
                    continue
                b,row=inspect(elf,s,A)
                if variant=='full':
                    helpers=[]
                    for ref in row['relocations'][:3]:
                        label=ref['symbol'].removeprefix('.text.').removeprefix('unlikely.')
                        sec,child,refs=text(elf,funcs[label])
                        addr=int(ref['destination'],16)
                        back=[r['offset'] for r in refs if r['symbol'].removeprefix('.text.')==n]
                        helpers.append(dict(name=label,start=addr,target_length=frames[addr]['end']-addr,
                                            length=len(child),sha256=digest(child),back=back))
                    row['helpers']=helpers
                candidates.append((b,row))
    if variant=='raw':
        assert not candidates
        return b'',dict(variant=variant,value_lengths=values)
    (b,row),=candidates
    return b,dict(row,variant=variant,value_lengths=values)


def build():
    data, rows = bytearray(), []
    for variant in VARIANTS:
        code,row=extract('c',variant)
        assert (code,row)==extract('d',variant)
        rows.append(dict(row,source_offset=len(data)))
        data.extend(code)
    return bytes(data),dict(target_sha256=SHA,bodies_sha256=digest(data),records=rows)


def verify(data,report):
    assert report['target_sha256']==SHA and report['bodies_sha256']==digest(data)
    assert [w['variant'] for w in report['records']]==VARIANTS
    off=0
    for row,n in zip(report['records'],[362,362,308,0,365,362,362]):
        mode=row['variant']
        assert row['source_offset']==off
        code=data[off:off+n]
        off+=n
        if mode=='raw':
            assert row['value_lengths']==[5532] and 'symbol' not in row
            print(mode, 'no from_str, deserialize',row['value_lengths'])
            continue
        assert row['start']==A and row['end']==A+362 and row['frame']==frames[A]
        assert row['source_body_sha256']==digest(code) and row['source_length']==n
        assert row['target_body_sha256']==digest(TARGET)
        assert row['symbol'].startswith('_ZN10serde_json2de8from_str17h')
        if n!=362:
            assert row['extent_mismatch'] and not row.get('relocation_qualified')
            print(mode, 'length',n)
            continue
        refs=row['relocations']
        fields=[{k:r[k] for k in ('offset','kind','symbol','addend')} for r in refs]
        assert bindings(A,TARGET,fields)==refs
        stats=compare(code,TARGET,refs)
        assert all(row[k]==v for k,v in stats.items())
        print(mode, 'raw',row['raw_equal_bytes'],'fixed',row['equal_non_relocation_bytes'])
        if mode=='depth':
            assert not row['relocation_qualified'] and row['equal_non_relocation_bytes']==223
            assert row['non_relocation_difference_offsets'][0]==67
            continue
        assert code==data[:362] and row['relocation_qualified']
        assert row['raw_equal_bytes']==334 and row['equal_non_relocation_bytes']==330
        assert [r['offset'] for r in refs]==[78,256,273,295,317,325,350,358]
        assert [int(r.get('relative',r['destination']),16) for r in refs]==[
            CHILD,0x1575390,0x158ab60,0x635de30,0x158ab60,0x1680cab,0x635de30,0x63f0a50]
        assert not compare(code,TARGET,refs[1:])['relocation_qualified']
        for bad in [read(A+1,n,'.text'),bytes([TARGET[0]^1])+TARGET[1:]]:
            assert not compare(code,bad,refs)['relocation_qualified']
        fde=frames[A]['fde']
        eh=read(fde,int.from_bytes(read(fde,4),'little')+4,'.eh_frame')
        assert eh[16]==4 and eh[21:].hex()==row['target_cfi']
        assert eh[21:].rstrip(b'\0')==bytes.fromhex(row['object_cfi']).rstrip(b'\0')
        assert read(frames[A]['lsda'],40).hex()==row['lsda']
        if mode=='full':
            assert [(h['length'],h['target_length'],h['back']) for h in row['helpers']]==[
                (6140,4967,[4467]),(207,102,[]),(377,529,[])]
            for h,r in zip(row['helpers'],refs):
                assert r['symbol'].endswith(h['name']) and h['start']==int(r['destination'],16)
                assert frames[h['start']]['end']==h['start']+h['target_length']
    assert off==len(data)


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
