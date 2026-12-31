"""RE-010 #3925. Place the six MessagePack readers with their code erased."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import re
import runpy
import struct

import capstone

HERE = Path(__file__).resolve().parent
BASE = Path('research/work-items/RE-002-node115-elf-rmp-message-readers')
PACKET = 'research/work-items/RE-010-i3925-vaults-rmp-pairs'
peer = runpy.run_path(str(BASE.parent/'RE-010-i3925-vaults-json-pairs/check.py'))
src = peer['src']
v, reg, extents, read_frames, unwind = (peer[k] for k in ('v','reg','extents','read_frames','unwind'))
CASES = {
    0x1935380: [0x1850600,0x18bc1f0], 0x1c46fa0: [0x1949fc0],
    0x31a1270: [0x2fd7260,0x3042e40], 0x332a1f0: [0x32e6100],
    0x4903120: [0x4827e70,0x488fb20], 0x4bc4210: [0x4973dc0],
}


def group(a):
    return 0 if a < 0x2a00000 else 1 if a < 0x46f0000 else 2


def key(f):
    k = json.dumps({n:t for n,t in f.items() if n != 'offset'},sort_keys=True)
    # The Ownership basis field calls this JSON reader in the first region.
    return k.replace('QuantityVisitor<Ntl, 24987504: u32>', 'QuantityVisitor<Ntl, 39709936: u32>')


def references(im,records,models):
    pool = defaultdict(lambda:defaultdict(list))
    names = defaultdict(list)
    for a,r in sorted(records.items()):
        m = models[r['model']]
        names[m['role']].append(a)
        if a in CASES or '>::any_inner::<' not in m['role'] or r['end']-a < 4000:
            continue
        code = im.read(a,r['end']-a,'.text')
        assert v.sha(code) == r['sha256']
        for f in m['fields']:
            off = f['offset']
            dest = a+off+struct.unpack_from('<i',code,off)[0]-f['addend']
            pool[group(a),key(f)][dest].append(a+off)
    return pool,names


def resolve(im,records,models):
    pool,names = references(im,records,models)
    ro, = [s for s in im.sections if s['name'] == '.rodata']
    base = ro['address']
    data = im.read(base,ro['size'],'.rodata')
    inverse = defaultdict(list)
    for x,y in im.relative.items():
        inverse[y].append(x)

    def literals(word):
        return [base+i.start() for i in re.finditer(re.escape(word),data)]

    def descriptor(words,anchor):
        text = bytes.fromhex(words[0]['bytes'])
        assert len(words)==2 and words[1]['value']==len(text)
        found = sorted((slot,y) for y in literals(text) for slot in inverse[y]
                       if slot>anchor and im.read(slot+8,8,'.data.rel.ro')==struct.pack('<Q',len(text)))
        return found[0],found

    # A table stores signed offsets from its first word, including
    # shared suffix tables. Index only the required first destinations.
    wanted = {a+f['table'][0] for a in CASES
              for f in models[records[a]['model']]['fields'] if 'table' in f}
    starts = defaultdict(list)
    for i,(n,) in enumerate(struct.iter_unpack('<i',data)):
        x = base+4*i
        if x+n in wanted:
            starts[x+n].append(x)

    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    proofs = {}
    for a,callers in CASES.items():
        m = models[records[a]['model']]
        assert not any(im.read(a,len(bytes.fromhex(m['body'])),'.text'))
        refs = []
        for c in callers:
            body = im.read(c,im.fdes[c]-c,'.text')
            refs += [(c,i.address,i.mnemonic) for i in md.disasm(body,c)
                     if i.mnemonic in ('call','jmp') and i.op_str==hex(a)]
        assert len(refs)==2 and {r[0] for r in refs}==set(callers)
        fields = m['fields']
        area = group(a)
        anchor, = {dest for f in fields if 'words' in f and 'Expected' in str(f)
                   for dest in pool[area,key(f)]}
        unique = [f['words'] for f in fields if 'words' in f and not pool[area,key(f)]]
        assert len(unique)==2 and unique[0]==unique[1]
        words = unique[0]
        (slot,y),candidates = descriptor(words,anchor)
        choices,alternatives = [],[]
        for f in fields:
            off = f['offset']
            other = pool[area,key(f)]
            if other:
                dest, = other
                via = ['peer',other[dest][0]]
                if 'QuantityVisitor<Ntl, 24987504:' in f.get('role',''):
                    altkey = key(f).replace('39709936: u32','39708256: u32')
                    alt, = pool[area,altkey]
                    assert alt!=dest
                    alternatives.append((off,alt,pool[area,altkey][alt][0]))
            elif 'table' in f:
                t = f['table']
                dest, = [x for x in starts[a+t[0]]
                         if im.read(x,len(t)*4,'.rodata')==struct.pack('<%di'%len(t),*(a+z-x for z in t))]
                via = ['table',len(t)]
            elif 'role' in f:
                targets = names[f['role']]
                if f['kind']==9:
                    callee, = targets
                    dest, = inverse[callee]
                    via = ['GOT',callee]
                else:
                    assert f['kind']==4 and len(targets)==3
                    dest = targets[area]
                    via = ['rank',targets]
            elif 'words' in f:
                assert f['words']==words
                dest,via = slot,['descriptor',y]
            else:
                word = bytes.fromhex(f['bytes'])
                if word==b'mptc':
                    dest, = literals(word)
                    via = ['unique']
                elif word==b'ptc':
                    dest,via = y-3,['prefix',y]
                else:
                    assert word==b'f'
                    b, = {z for j in fields if j.get('bytes')=='62' for z in pool[area,key(j)]}
                    dest,via = b-1,['prefix',b]
                assert im.read(dest,len(word),'.rodata')==word
            if via[0] in ('GOT','rank'):
                start = via[1] if via[0]=='GOT' else dest
                r = records[start]
                assert start not in CASES and im.fdes[start]==r['end']
                assert v.sha(im.read(start,r['end']-start,'.text'))==r['sha256']
            choices.append([off,dest,*via])
        assert len(alternatives) == (2 if 'Ownership' in m['role'] else 0)
        proofs[a] = dict(callers=refs,anchor=anchor,candidates=candidates,
                         choices=choices,alternatives=alternatives)
    return proofs


def compare(data,fs,a,model,proof):
    body = bytes.fromhex(model['body'])
    target = v.va_bytes(data,a,len(body))
    assert fs[a]['section']=='.text' and fs[a]['end']==a+len(body)
    fields = [dict(f,width=4) for f in model['fields']]
    result = v.bp.compare(body,target,fields)
    assert result['relocation_qualified'] and not result['raw_equal']
    hits = v.masked_hits(data,body,fields)
    assert hits==[x for x in CASES if fs[x]['end']-x==len(body)]
    code = bytearray(body)
    for (off,dest,*_),f in zip(proof['choices'],fields,strict=True):
        assert off==f['offset'] and f['kind'] in (2,4,9) and f['addend']==-4
        assert code[off:off+4]==bytes(4)
        struct.pack_into('<i',code,off,dest-a-off-4)
    assert code==target and v.masked_hits(data,bytes(code),[])==[a]
    for off,*_ in proof['choices']:
        wrong = code.copy()
        wrong[off] ^= 1
        assert wrong!=target
    for off,alt,_ in proof['alternatives']:
        wrong = code.copy()
        struct.pack_into('<i',wrong,off,alt-a-off-4)
        assert wrong!=target and v.bp.compare(bytes(wrong),target,fields)['relocation_qualified']
    for delta in (-1,1):
        assert v.va_bytes(data,a+delta,len(code))!=code
    return bytes(code),result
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
    models = doc['models']
    records = {r['start']:r for r in doc['records']}
    assert doc['target_sha256']==v.TARGET_SHA256
    lib = runpy.run_path(str(BASE/'replay.py'))['base']
    assert all(records[a]['own'] for a in CASES)
    for out in (d,e):
        compiled = {json.dumps(m,sort_keys=True) for m in lib.extract(out)}
        assert all(json.dumps(model,sort_keys=True) in compiled for model in models)
    print('both builds contain all recorded models')
    sec = next(s for s in im.sections if s['name']=='.text')
    blank = bytearray(data)
    for a in CASES:
        off = a-sec['address']+sec['offset']
        n = records[a]['end']-a
        blank[off:off+n] = bytes(n)
    im.data = bytes(blank)
    predictions = resolve(im,records,models)
    im.data = data
    prior = json.loads((BASE.parent/'RE-010-i3925-vaults-outer-rmp/records.json').read_bytes())
    slot = prior['personality_slot']
    assert prior['target_sha256']==v.TARGET_SHA256 and im.relative[slot]==prior['personality_function']
    windows,rows,placed = [],[],b''
    registry = reg.load()['windows']
    for a,proof in predictions.items():
        r = records[a]
        model = models[r['model']]
        frames = read_frames(d.parent,dict(model,kind=d.name))
        assert frames==read_frames(e.parent,dict(model,kind=e.name))
        unw = unwind(data,fs,a,frames,slot)
        code,before = compare(data,fs,a,model,proof)
        n = len(code)
        old, = [w for w in registry if w['target']=='node115' and w['start']<a+n and w['end']>a]
        if old.get('placement_evidence')==PACKET+'/records.json':
            old = old['prior_candidate']
        assert old['component']=='vaults' and old['id']==f'elf-rmp-message-readers-{a:x}'
        assert old['target_body_sha256']==v.sha(code)==r['sha256']
        assert (old['start'],old['end'])==(a,a+n)
        s = old['source']
        body = bytes.fromhex(model['body'])
        assert v.sha(body)==s['body_sha256'] and body==Path(s['path']).read_bytes()[s['offset']:s['offset']+n]
        source = dict(path=PACKET+'/placed.bin',encoding='binary',offset=len(placed),length=n,body_sha256=v.sha(code))
        w = dict(old,source=source,placement_evidence=PACKET+'/records.json',prior_candidate=old,
                 boundary_basis='Complete .text FDE and MessagePack reader STT_FUNC, six erased readers, visitor and unwind replay')
        del w['relocations']
        windows.append(w)
        rows.append(dict(start=a,end=a+n,model=r['model'],prediction=proof,unwind=unw,
                         object_sha256=v.sha(body),placed_sha256=v.sha(code),before=before,offset=len(placed)))
        print(hex(a),n,before['raw_equal_bytes'],len(model['fields']),Counter(x[2] for x in proof['choices']),v.sha(code))
        placed += code
    print('totals',sum(r['before']['raw_equal_bytes'] for r in rows),len(placed))
    print('CIE, FDE and LSDA exact. Rejected shifts and wrong displacements. Rejected six alternative Ntl calls. Unique placed matches.')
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
