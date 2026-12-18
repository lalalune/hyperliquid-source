"""Static comparison of two Rayon dispatchers with different closure captures."""
from contextlib import ExitStack
from pathlib import Path
import json
import struct
import sys
from elftools.elf.elffile import ELFFile

sys.path.insert(0,'research/work-items/RE-002-rayon-list-complete')
from folders import SHA, CS, bindings, compare, digest, frames, linked, read, rel32, slots, text
from reader import inspect, relocations

HERE = Path(__file__).resolve().parent
SITES = {0x3b917f0:(136,0x44ec410,0x44ec4e8),0x3b91980:(200,0x3ebfdb0,0x3ec0157)}
OLD = Path('research/work-items/RE-002-i3929-harness-same-extent-wave2')
CENSUS = json.loads((OLD/'census.json').read_bytes())
assert CENSUS['target_sha256'] == SHA


def tls_body(obj,s,a):
    sec,body,refs = text(obj,s)
    t = read(a,frames[a]['end']-a)
    assert len(body) == len(t)
    fields = []
    for r in refs:
        i = r['offset']
        assert body[i:i+4] == bytes(4)
        if r['kind'] == 22:
            fields.append(dict(r,relaxation='gottpoff-ie-le',tls=struct.unpack_from('<i',t,i)[0]))
        else:
            fields.extend(bindings(a,t,[r]))
    m = compare(body,t,fields)
    assert m['relocation_qualified']
    frame = frames[a]
    eh = frame['fde']
    raw = read(eh,4+int.from_bytes(read(eh,4),'little'),'.eh_frame')
    assert frame['lsda'] is None and raw[16]==0
    ref, = [x for x in relocations(obj,'.eh_frame') if x['symbol']==sec]
    p = ref['offset']
    data = obj.get_section_by_name('.eh_frame').data()
    assert struct.unpack_from('<IB',data,p+4) == (len(body),0)
    cfi = data[p+9:p-4+struct.unpack_from('<I',data,p-8)[0]]
    assert cfi.rstrip(b'\0') == raw[17:].rstrip(b'\0')
    return body,dict(m,start=a,end=a+len(body),frame=frame,cfi=cfi.hex(),symbol=s.name,
                     source_body_sha256=digest(body),target_body_sha256=digest(t),relocations=fields)


def build(pass_id,variant):
    d = Path('work/i28worker-'+pass_id,variant)
    with ExitStack() as stack:
        def load(path):
            return ELFFile(stack.enter_context(path.open('rb')))
        binary = load(d/'bin')
        defs = {}
        for path in sorted(d.glob('*.rcgu.o')):
            obj = load(path)
            for s in obj.get_section_by_name('.symtab').iter_symbols():
                if s.name and s['st_size'] and type(s['st_shndx']) == int:
                    defs.setdefault(s.name,[]).append((obj,s))
        def definition(label):
            pair, = defs[label.removeprefix('.text.')]
            return pair
        out = {}
        for k in defs:
            if 'registry9in_worker17h' not in k:
                continue
            obj,s = definition(k)
            code = text(obj,s)[1]
            a, = [a for a,(n,_,_) in SITES.items() if struct.unpack_from('<I',code,112)[0] == n]
            body,row = tls_body(obj,s,a)
            refs = row['relocations']
            pc,bits = linked(binary,k)
            assert compare(body,bits,refs)['relocation_qualified']
            row.update(variant=variant,linked=pc,linked_sha256=digest(bits),helpers=[])
            for r in refs:
                if r['kind'] != 4:
                    continue
                child = definition(r['symbol'])
                addr = int(r['destination'],16)
                sym = child[1].name
                dest,_ = linked(binary,sym)
                assert dest == rel32(pc,bits,r['offset'])
                if r['offset']==84:
                    # Join logic differs, including its application callbacks.
                    raw = text(*child)[1]
                    assert len(raw) != frames[addr]['end']-addr
                    h = dict(start=addr,frame=frames[addr],symbol=sym,source_length=len(raw),
                             source_body_sha256=digest(raw),target_body_sha256=digest(read(addr,frames[addr]['end']-addr)))
                else:
                    _,h = inspect(*child,addr)
                    assert bool(h.get('relocation_qualified')) == (variant=='main')
                row['helpers'].append(dict(h,field=r['offset'],linked=dest))
            _,row['global_registry'] = inspect(*definition(refs[1]['symbol']),0x5bbc210)
            ob,sym = definition(refs[4]['symbol'])
            table = ob.get_section(sym['st_shndx'])
            assert table.data() == bytes(8)
            ptr, = relocations(ob,table.name)
            assert (ptr['kind'],ptr['offset'],ptr['addend']) == (1,0,0)
            _,cb = tls_body(*definition(ptr['symbol']),0x3ced370)
            slot = rel32(pc,bits,133)
            edge, = [r for r in binary.get_section_by_name('.rela.dyn').iter_relocations()
                     if r['r_offset']==slot and r['r_info_type']==8]
            assert edge['r_addend'] == linked(binary,ptr['symbol'])[0]
            row['callback'] = dict(cb,linked_slot=slot,linked=edge['r_addend'])
            assert a not in out
            out[a] = row,body
        assert set(out) == set(SITES)
        return out


def check(a,row,b):
    n,caller,site = SITES[a]
    code = read(caller,frames[caller]['end']-caller)
    ins, = [i for i in CS.disasm(code,caller) if i.address == site]
    assert ins.bytes[0]==0xe8 and rel32(caller,code,site-caller+1)==a
    row.update(caller=caller,site=site,call=ins.bytes.hex(),capture=n)
    assert row['frame'] == frames[a] and row['end']==a+168
    t = read(a,168)
    assert digest(t)==row['target_body_sha256'] and digest(b)==row['source_body_sha256']
    refs = row['relocations']
    assert [r['offset'] for r in refs] == [20,44,84,121,133,146,162]
    assert refs[0]['tls']==-1160 and 'WORKER_THREAD_STATE' in refs[0]['symbol']
    assert t[17:24].hex()=='49c7c478fbffff' and b[17:24].hex()=='4c8b2500000000'
    assert refs[1]['relative']=='0x5bbc210' and refs[3]['symbol']=='memcpy'
    assert refs[3]['destination']=='0x64df508' and refs[4]['destination']=='0x6474550'
    assert slots[0x6474550]==row['callback']['start']==0x3ced370
    assert [r['tls'] for r in row['callback']['relocations'] if r['kind']==22]==[-1176,-1176]
    assert struct.unpack_from('<I',b,112)[0]==n
    m = compare(b,t,refs)
    assert m['relocation_qualified'] and all(row[k]==v for k,v in m.items())
    assert not compare(b,t,refs[1:])['relocation_qualified']
    assert not compare(b,bytes([t[0]^1])+t[1:],refs)['relocation_qualified']
    for bad in (read(a+1,168),t[:19]+bytes([t[19]^1])+t[20:]):
        try:
            compare(b,bad,refs)
        except ValueError as e:
            assert 'Relaxation' in str(e)
        else:
            raise AssertionError('accepted modified TLS instruction')
    old, = [r for r in CENSUS['records'] if r['start']==a]
    off = old['source_offset']
    prior = (OLD/'bodies.bin').read_bytes()[off:off+168]
    assert digest(prior)==old['source_body_sha256']
    assert compare(prior,t,old['relocations'])['non_relocation_difference_offsets']==[10,94,112]
    row['previous'] = old['source_body_sha256']


def main():
    mode = sys.argv[1:]
    assert mode in ([],['--write'],['--replay'])
    path,code = HERE/'records.json',HERE/'bodies.bin'
    rows,blob = [],bytearray()
    print('#115',SHA)
    with open('artifacts/node/115/hl-node','rb') as fp:
        elf = ELFFile(fp)
        ref, = [r for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_offset']==0x64df508]
        assert ref['r_info_type']==6 and elf.get_section_by_name('.dynsym').get_symbol(ref['r_info_sym']).name=='memcpy'
    for variant in ('main','words'):
        if mode != ['--replay']:
            result = build('a',variant)
            assert result == build('b',variant)
        for a in SITES:
            if mode == ['--replay']:
                r = json.loads(path.read_bytes())['records'][len(rows)]
                b = code.read_bytes()[len(blob):len(blob)+168]
            else:
                r,b = result[a]
                r['source_offset'] = len(blob)
            assert r['start']==a and r['source_offset']==len(blob) and r['variant']==variant
            check(a,r,b)
            print(variant,hex(a),r['capture'],r['raw_equal_bytes'],r['equal_non_relocation_bytes'],
                  'registry',r['global_registry'].get('relocation_qualified'),'callback',r['callback']['raw_equal_bytes'])
            for h in r['helpers']:
                print(' ',hex(h['start']),h['source_length'],h['frame']['end']-h['start'],h.get('relocation_qualified',False))
            rows.append(r)
            blob.extend(b)
        assert rows[-2]['linked'] != rows[-1]['linked']
        assert rows[-2]['callback']['linked'] == rows[-1]['callback']['linked']
    assert blob[:336] == blob[336:]
    for f,b in [(code,bytes(blob)),(path,(json.dumps(dict(target_sha256=SHA,records=rows),
                                                   sort_keys=True,separators=(',',':'))+'\n').encode())]:
        if mode == ['--write']:
            f.write_bytes(b)
        else:
            assert f.read_bytes()==b


if __name__ == '__main__':
    main()
