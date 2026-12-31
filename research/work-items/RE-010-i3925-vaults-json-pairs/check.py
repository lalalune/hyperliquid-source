"""RE-010 #3925. Recover four JSON readers from other derived structs."""
import argparse
from collections import defaultdict
import io
import json
from pathlib import Path
import re
import runpy
import struct

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
BASE = Path('research/work-items/RE-002-node115-elf-json-struct-readers')
PACKET = 'research/work-items/RE-010-i3925-vaults-json-pairs'
src = runpy.run_path(str(BASE/'replay.py'))
lib = runpy.run_path('research/work-items/RE-010-i3925-vaults-sub-pretty/check.py')
v, reg, extents, frame = (lib[k] for k in ('v','reg','extents','frame'))
CASES = {
    0x1ea8510: [(0x1e8fbd0,0x1e8fd43),(0x1e8fbd0,0x1e9013e)],
    0x1f64650: [(0x1d72b00,0x1d72b40),(0x1d7f620,0x1d8156c)],
    0x3ff2cc0: [(0x3ef03b0,0x3ef03f0),(0x3efb050,0x3efcf73)],
    0x402c950: [(0x4010050,0x40101c6),(0x4010050,0x40105be)],
}


def read_frames(out,model):
    body = bytes.fromhex(model['body'])
    found = []
    for path in (out/model['kind']/'objects').glob('*.o'):
        raw = path.read_bytes()
        if body not in raw:
            continue
        obj = ELFFile(io.BytesIO(raw))
        tab = obj.get_section_by_name('.symtab')
        eh = obj.get_section_by_name('.eh_frame').data()
        rs = {r['r_offset']:r for r in obj.get_section_by_name('.rela.eh_frame').iter_relocations()}

        def ref(pos):
            r = rs[pos]
            assert r['r_info_type']==2 and r['r_addend']==0
            return tab.get_symbol(r['r_info_sym'])

        def record(pos):
            n, = struct.unpack_from('<I',eh,pos)
            return eh[pos:pos+n+4]

        for sym in tab.iter_symbols():
            if sym['st_info']['type']!='STT_FUNC' or sym['st_size']!=len(body):
                continue
            if obj.get_section(sym['st_shndx']).data()!=body:
                continue
            assert sym['st_value']==0
            pc, = [pos for pos,r in rs.items() if tab.get_symbol(r['r_info_sym'])['st_shndx']==sym['st_shndx']]
            assert ref(pc)['st_value']==0
            c = pc-4-struct.unpack_from('<I',eh,pc-4)[0]
            assert ref(c+19).name.endswith('rust_eh_personality')
            exception = ref(pc+9)
            section = obj.get_section(exception['st_shndx'])
            assert section.name.startswith('.gcc_except_table') and exception['st_value']==0
            assert not obj.get_section_by_name('.rela'+section.name)
            found.append((record(c),record(pc-8),section.data()))
    result, = found
    return result


def unwind(data,fs,a,frames,personality):
    row = fs[a]
    c,f,ls = frames
    assert len(c)==32 and len(f)==84 and len(ls)==92 and ls[:4]==bytes.fromhex('ff9b5501')
    assert c[19:23]==f[8:12]==f[17:21]==bytes(4)
    cie,fde = bytearray(c),bytearray(f)
    struct.pack_into('<i',cie,19,personality-row['cie']-19)
    struct.pack_into('<Ii',fde,4,row['fde']+4-row['cie'],a-row['fde']-8)
    struct.pack_into('<i',fde,17,row['lsda']-row['fde']-17)
    assert frame(data,row,'cie')==cie and frame(data,row,'fde')==fde
    assert v.va_bytes(data,row['lsda'],len(ls))==ls
    assert ls[5+ls[4]:][:2]==b'\x7f\x00'
    return dict(target=row,cie=cie.hex(),fde=fde.hex(),lsda=ls.hex())


def token(f):
    return json.dumps({k:x for k,x in f.items() if k not in ('offset','addend')},sort_keys=True)


def references(im,records,models):
    # Only the other 174 complete FDEs contribute field destinations.
    pool = defaultdict(lambda:defaultdict(set))
    for a,r in records.items():
        if a in CASES:
            continue
        code = im.read(a,r['end']-a,'.text')
        obj = models[r['model']]
        assert src['match'](obj,code,a,im) is not None
        for f in obj['fields']:
            off = f['offset']
            dst = a+off+struct.unpack_from('<i',code,off)[0]-f['addend']
            pool[src['crate'](a),token(f)][dst].add((a,off))
    return pool


def predict(a,im,fs,models,model,pool):
    code = bytes.fromhex(model['body'])
    assert im.read(a,len(code),'.text')==bytes(len(code))
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    for caller,site in CASES[a]:
        b = im.read(caller,fs[caller]['end']-caller,'.text')
        ins, = [i for i in md.disasm(b,caller) if i.address==site]
        assert ins.bytes[0]==0xe8 and site+5+struct.unpack_from('<i',ins.bytes,1)[0]==a

    def shared(f):
        return pool[src['crate'](a),token(f)]

    fields = model['fields']
    witnesses = {}
    bound = {}
    for f in fields:
        if shared(f):
            (d,sites), = shared(f).items()
            bound[token(f)] = d
            witnesses[f['offset']] = min(sites)
    expected, = {bound[token(f)] for f in fields if 'words' in f and token(f) in bound}
    choices = {}
    for f in fields:
        if 'words' not in f or shared(f) or token(f) in bound:
            continue
        words = f['words']
        if 'bytes' in words[0]:
            lit = bytes.fromhex(words[0]['bytes'])
            candidates = [p for p,d in im.relative.items() if d<0x1000000 and
                          im.data[d:d+len(lit)]==lit and src['words'](words,p,im) is not None]
            desc = min(p for p in candidates if p>expected)
            bound[token(f)] = desc
            choices['descriptor'] = sorted(candidates)
        else:
            role = words[-1]['role']
            naming, = [x for x in models if x['role']==role]
            n = len(bytes.fromhex(naming['body']))
            fmt = [p for p,e in im.fdes.items() if e-p==n and
                   src['match'](naming,im.read(p,n,'.text'),p,im) is not None]
            candidates = [p-24 for p,d in im.relative.items() if d in fmt and
                          src['words'](words,p-24,im) is not None]
            bound[token(f)] = min(p for p in candidates if p>expected)
            choices['vtable'] = sorted(candidates)
            choices['methods'] = sorted(fmt)
    ro = next(s for s in im.sections if s['name']=='.rodata')
    assert ro['address']==ro['offset']
    base = ro['address']
    blob = im.read(base,ro['size'],'.rodata')
    for f in fields:
        if token(f) in bound:
            continue
        lit = bytes.fromhex(f['bytes'])
        if lit==b'f':
            b, = {bound[token(g)] for g in fields if g.get('bytes')=='62'}
            d = b-1
            assert im.read(d,6,'.rodata')==b'fbonvl'
        elif lit==b'ptc':
            d = im.relative[desc]-3
        else:
            assert lit==b'mptc'
            d, = [base+x.start() for x in re.finditer(lit,blob)]
        bound[token(f)] = d
    for f in fields:
        if 'bytes' in f:
            lit = bytes.fromhex(f['bytes'])
            assert im.read(bound[token(f)],len(lit),'.rodata')==lit
    return dict(calls=CASES[a],expected=expected,choices=choices,peers=witnesses,
                destinations=[bound[token(f)] for f in fields])


def compare(data,fs,a,model,proof):
    body = bytes.fromhex(model['body'])
    fields = model['fields']
    n = len(body)
    target = v.va_bytes(data,a,n)
    assert fs[a]['end']==a+n and fs[a]['section']=='.text'
    hits = v.masked_hits(data,body,fields)
    assert hits==[a]
    result = v.bp.compare(body,target,fields)
    assert result['relocation_qualified']
    out = bytearray(body)
    for f,d in zip(fields,proof['destinations'],strict=True):
        off = f['offset']
        assert f['kind'] in (2,4,9) and f['addend']==-4 and out[off:off+4]==bytes(4)
        struct.pack_into('<i',out,off,d-a-off-4)
    assert out==target and v.masked_hits(data,bytes(out),[])==[a]
    assert not v.bp.compare(body,v.va_bytes(data,a+1,n),fields)['relocation_qualified']
    mask = {f['offset']+i for f in fields for i in range(4)}
    assert len(mask)==4*len(fields)
    for i in (0,n//2,n-1):
        while i in mask:
            i -= 1
        bad = bytearray(body)
        bad[i] ^= 1
        assert not v.bp.compare(bytes(bad),target,fields)['relocation_qualified']
    try:
        v.bp.compare(body[:-1],target,fields)
    except ValueError:
        pass
    else:
        raise AssertionError('truncated object accepted')
    for f in fields:
        bad = out.copy()
        bad[f['offset']] ^= 1
        assert bad!=target and v.bp.compare(bytes(bad),target,fields)['relocation_qualified']
    alternatives = 0
    for kind in ('descriptor','vtable'):
        ix = [i for i,f in enumerate(fields) if 'words' in f and
              proof['destinations'][i] in proof['choices'][kind]]
        assert ix
        for choice in proof['choices'][kind]:
            bad = out.copy()
            for i in ix:
                off = fields[i]['offset']
                struct.pack_into('<i',bad,off,choice-a-off-4)
            if bad!=target:
                alternatives += 1
                assert v.bp.compare(bytes(bad),target,fields)['relocation_qualified']
    assert alternatives==8
    return bytes(out),result


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('builds',type=Path,nargs=2)
    ap.add_argument('--write',action='store_true')
    ap.add_argument('--register',action='store_true')
    args = ap.parse_args()
    d,e = args.builds
    assert d.resolve()!=e.resolve()
    im = src['Image']()
    data = im.data
    assert v.sha(data)==src['SHA']==v.TARGET_SHA256
    print(v.TARGET_SHA256)
    fs = extents(data)
    doc = json.loads((BASE/'records.json').read_bytes())
    models = src['extract'](d)
    assert models==src['extract'](e)==doc['models']
    records = {r['start']:r for r in doc['records']}
    assert len(records)==178
    print('two builds agree on the original reader and naming models')
    sec = next(s for s in im.sections if s['name']=='.text')
    blank = bytearray(data)
    for a in CASES:
        off = a-sec['address']+sec['offset']
        n = records[a]['end']-a
        blank[off:off+n] = bytes(n)
    im.data = bytes(blank)
    pool = references(im,records,models)
    predictions = {a:predict(a,im,fs,models,models[records[a]['model']],pool) for a in CASES}
    im.data = data
    prior = json.loads((BASE.parent/'RE-010-i3925-vaults-outer-rmp/records.json').read_bytes())
    slot = prior['personality_slot']
    assert prior['target_sha256']==v.TARGET_SHA256 and im.relative[slot]==prior['personality_function']
    windows,rows,placed = [],[],b''
    registry = reg.load()['windows']
    for a,proof in predictions.items():
        r = records[a]
        model = models[r['model']]
        frames = read_frames(d,model)
        assert frames==read_frames(e,model)
        unw = unwind(data,fs,a,frames,slot)
        code,before = compare(data,fs,a,model,proof)
        assert src['match'](model,code,a,im) is not None
        n = len(code)
        old, = [w for w in registry if w['target']=='node115' and w['start']<a+n and w['end']>a]
        if old.get('placement_evidence')==PACKET+'/records.json':
            old = old['prior_candidate']
        assert old['component']=='vaults' and old['id']==f'node115-fp-elf-json-struct-reader-{a:x}'
        assert old['target_body_sha256']==v.sha(code)==r['sha256']
        assert (old['start'],old['end'])==(a,a+n)
        s = old['source']
        body = bytes.fromhex(model['body'])
        assert v.sha(body)==s['body_sha256'] and body==Path(s['path']).read_bytes()[s['offset']:s['offset']+n]
        source = dict(path=PACKET+'/placed.bin',encoding='binary',offset=len(placed),length=n,body_sha256=v.sha(code))
        w = dict(old,source=source,placement_evidence=PACKET+'/records.json',prior_candidate=old,
                 boundary_basis='Complete .text FDE and typed layout probe STT_FUNC, four erased readers, visitor and unwind replay')
        del w['relocations']
        windows.append(w)
        rows.append(dict(start=a,end=a+n,model=r['model'],prediction=proof,unwind=unw,
                         object_sha256=v.sha(body),placed_sha256=v.sha(code),before=before,offset=len(placed)))
        print(hex(a),n,before['raw_equal_bytes'],len(model['fields']),len(proof['peers']),v.sha(code))
        placed += code
    print('totals',sum(r['before']['raw_equal_bytes'] for r in rows),len(placed))
    print('CIE, FDE and LSDA exact. Rejected shifts, wrong displacements and 32 alternate table placements.')
    out = dict(target_sha256=v.TARGET_SHA256,personality_slot=slot,source=str(BASE),records=rows)
    files = {'placed.bin':placed,'records.json':(json.dumps(out,indent=1, sort_keys=True)+'\n').encode()}
    for key,b in files.items():
        if args.write:
            (HERE/key).write_bytes(b)
        assert (HERE/key).read_bytes()==b
    if args.register:
        reg.replace_windows(windows,evidence={PACKET+'/'+key:v.sha(b) for key,b in files.items()})


if __name__=='__main__':
    main()
