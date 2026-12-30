"""RE-010 #3925. Follow Debug float and calendar calls in the same two builds."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

BASE = Path('research/work-items')
HERE = Path(__file__).resolve().parent
PACKET = 'research/work-items/RE-010-i3925-vaults-debug-calls'
DEBUG = BASE/'RE-010-i3925-vaults-debug-tables'
lib = runpy.run_path(str(DEBUG/'check.py'))
v,reg,extents,frame,relatives = (lib[k] for k in ('v','reg','extents','frame','relatives'))


def records(path):
    doc = json.loads(path.read_bytes())
    assert doc['target_sha256']==v.TARGET_SHA256
    return doc['records']


def callees(data,parents):
    rel = relatives(ELFFile(io.BytesIO(data)))
    names = {}
    edges = []
    for row in parents:
        a = row['start']
        if a not in (0x1628bc0,0x162a760,0x1688450):
            continue
        for r,d in zip(row['slots'],row['predicted'],strict=True):
            if r['kind']==2:
                continue
            i = a+r['offset']
            assert i+struct.unpack('<i',v.va_bytes(data,i,4))[0]-r['addend']==d
            assert r['kind'] in (4,9)
            hit = rel[d] if r['kind']==9 else d
            name = r['symbol'].removeprefix('.text.')
            assert names.setdefault(name,hit)==hit
            edges.append(dict(caller=a,field=i,reference=d,callee=hit))
    assert len(names)==len(set(names.values()))==7 and len(edges)==10
    return names,edges


def placements(hit,symbol,b,prior):
    # These are existing static link hypotheses, not inferred from our target displacements.
    if hit==0x1680500:
        return [],v.sha(b)
    if hit in (0x1688a20,0x1688c00):
        rec, = [r for r in prior['shared'] if r['id'].endswith(f'{hit:x}')]
        assert rec['source_symbol']==symbol and rec['source_sha256']==v.sha(b)
        fields = []
        for offset,kind,addend,index in rec['fields']:
            d, = rec['references'][index]['choices']
            fields.append((offset,kind,addend,d))
    else:
        group = 'assert' if hit==0x1680cbf else 'float'
        rec, = [r for r in prior[group] if r['start']==hit]
        assert rec['unlinked_sha256']==v.sha(b)
        build, = rec['builds']
        assert build['symbol']==symbol
        fields = [(i,k,add,d) for i,k,_,d,add in build['fields']]
    return fields,rec['sha256']


def replay(directory,data,fs,names,prior):
    exe = (directory/'fields').read_bytes()
    syms = ELFFile(io.BytesIO(exe)).get_section_by_name('.symtab')
    reb = extents(exe)
    rows = []
    for path in sorted(directory.glob('fields.core*.rcgu.o')):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        tab = obj.get_section_by_name('.symtab')
        for sym in tab.iter_symbols():
            if sym['st_info']['type']!='STT_FUNC' or sym.name not in names:
                continue
            hit = names[sym.name]
            sec = obj.get_section(sym['st_shndx'])
            n,b = sym['st_size'],sec.data()
            assert sym['st_value']==0 and n==len(b)
            row = fs[hit]
            assert row['section']=='.text' and n==row['end']-hit
            fields,digest = placements(hit,sym.name,b,prior)
            rela = obj.get_section_by_name('.rela'+sec.name)
            rs,code = [],bytearray(b)
            for r,(i,k,add,d) in zip(rela.iter_relocations() if rela else [],fields,strict=True):
                assert (r['r_offset'],r['r_info_type'],r['r_addend'])==(i,k,add)
                assert code[i:i+4]==bytes(4)
                struct.pack_into('<i',code,i,d+add-hit-i)
                rs.append(dict(offset=i,kind=k,width=4,addend=add,destination=d))
            target = v.va_bytes(data,hit,n)
            assert bytes(code)==target and v.sha(code)==digest
            before = v.bp.compare(b,target,rs)
            assert before['relocation_qualified'] and v.masked_hits(data,bytes(code),[])==[hit]
            assert not v.bp.compare(b,v.va_bytes(data,hit+1,n),rs)['relocation_qualified']
            for r in rs:
                bad = code.copy()
                bad[r['offset']] ^= 1
                assert bad!=target and v.bp.compare(bytes(bad),target,rs)['relocation_qualified']
            wrong = bytearray(b)
            wrong[0] ^= 1
            assert not v.bp.compare(bytes(wrong),target,rs)['relocation_qualified']
            linked, = syms.get_symbol_by_name(sym.name)
            a = linked['st_value']
            assert linked['st_size']==n==reb[a]['end']-a
            assert v.bp.compare(b,v.va_bytes(exe,a,n),rs)['relocation_qualified']
            assert row['lsda'] is None and reb[a]['lsda'] is None
            cie = frame(exe,reb[a],'cie')
            assert cie==frame(data,row,'cie')
            moved = bytearray(frame(exe,reb[a],'fde'))
            struct.pack_into('<Ii',moved,4,row['fde']+4-row['cie'],hit-row['fde']-8)
            assert moved==frame(data,row,'fde')
            moved[-1] ^= 1
            assert moved!=frame(data,row,'fde')
            moved[-1] ^= 1
            rows.append(dict(start=hit,end=hit+n,symbol=sym.name,object_sha256=v.sha(b),slots=rs,
                             placed_sha256=digest,comparison=before,frame=row,cie=cie.hex(),fde=moved.hex()))
    assert sorted(x['start'] for x in rows)==sorted(names.values())
    return sorted(rows,key=lambda r:r['start'])


def promote(data,parents,register):
    existing = reg.load()['windows']
    new = []
    binary = (DEBUG/'placed.bin').read_bytes()
    for r in parents[:2]:
        a,end = r['start'],r['end']
        assert a in (0x44dbab0,0x44e5c60)
        old, = [w for w in existing if w['target']=='node115' and w['start']<end and w['end']>a]
        if old.get('placement_evidence')==PACKET+'/records.json':
            old = old['prior_candidate']
        assert old['component']=='vaults' and (old['start'],old['end'])==(a,end)
        assert old['evidence'].endswith('RE-001-i3925-vaults-debug-literals/comparison.json')
        assert old['prior_candidate']['prior_candidate']['source']['body_sha256']==r['object_sha256']
        s = old['source']
        off,n = s['offset'],end-a
        prev = Path(s['path']).read_bytes()[off:off+n]
        code = bytearray(prev)
        ptr = old['relocations']
        slots = json.loads(Path(ptr['path']).read_text(encoding="utf-8"))
        for key in ptr['pointer']:
            slots = slots[key]
        destinations = {x['offset']:d for x,d in zip(r['slots'],r['predicted'],strict=True)}
        for x in slots:
            pos = x['offset']
            assert code[pos:pos+4]==bytes(4) and x['addend']==-4
            struct.pack_into('<i',code,pos,destinations[pos]-a-pos-4)
        i = r['placed_offset']
        assert bytes(code)==binary[i:i+n]==v.va_bytes(data,a,n)
        assert v.sha(code)==old['target_body_sha256']
        diff = sum(x!=y for x,y in zip(code,prev,strict=True))
        print(hex(a),n,len(slots),'additional equal bytes',diff)
        src = dict(path=str(DEBUG/'placed.bin'),encoding='binary',offset=i,length=n,body_sha256=v.sha(code))
        item = dict(old,source=src,placement_evidence=PACKET+'/records.json',prior_candidate=old,
                    boundary_basis='Complete .text FDE and typed STT_FUNC, six Debug vtables, placed calls and frame replay')
        del item['relocations']
        new.append(item)
    if register:
        pins = {str(DEBUG/k):v.sha((DEBUG/k).read_bytes()) for k in ['records.json','placed.bin']}
        pins[PACKET+'/records.json'] = v.sha((HERE/'records.json').read_bytes())
        reg.replace_windows(new,evidence=pins)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--write',action='store_true')
    ap.add_argument('--register',action='store_true')
    args = ap.parse_args()
    data = v.load_target()
    print(v.TARGET_SHA256)
    fs = extents(data)
    parents = records(DEBUG/'records.json')
    names,edges = callees(data,parents)
    prior = {k:records(BASE/f'RE-002-node115-{p}-link/linked-comparison.json') for k,p in
             [('shared','sysroot-shared-bindings'),('float','std-float'),('assert','std-assert')]}
    rows = replay(Path('work/v28/f1'),data,fs,names,prior)
    assert rows==replay(Path('work/v28/f2'),data,fs,names,prior)
    for r in rows:
        print(hex(r['start']),r['end']-r['start'],len(r['slots']),len(r['fde'])//2,r['placed_sha256'])
    doc = dict(target_sha256=v.TARGET_SHA256,parent_packet=str(DEBUG),edges=edges,records=rows)
    if args.write:
        (HERE/'records.json').write_text(json.dumps(doc,indent=1)+'\n', encoding="utf-8")
    assert json.loads((HERE/'records.json').read_text(encoding="utf-8"))==doc
    promote(data,parents,args.register)


if __name__=='__main__':
    main()
