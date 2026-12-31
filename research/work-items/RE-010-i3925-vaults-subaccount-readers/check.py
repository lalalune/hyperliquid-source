"""RE-010 #3925. Place the nine SubAccount functions with their code erased."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import re
import runpy
import struct

import capstone

HERE = Path(__file__).resolve().parent
BASE = Path('research/work-items/RE-002-node115-elf-rmp-action-readers')
PACKET = 'research/work-items/RE-010-i3925-vaults-subaccount-readers'
peer = runpy.run_path(str(BASE.parent/'RE-010-i3925-vaults-json-pairs/check.py'))
src = peer['src']
v, reg, extents, read_frames, unwind = (peer[k] for k in ('v','reg','extents','read_frames','unwind'))
from elftools.elf.elffile import ELFFile

CASES = {
    0x180b900: [], 0x180f510: [], 0x1afe870: [0x26841f0],
    0x2f906b0: [], 0x2f94620: [], 0x307c910: [0x38acb90],
    0x47e30d0: [], 0x47e6e30: [], 0x4c06d70: [0x58c83e0],
}
STRING = [0x18782c0,0x2fff3a0,0x484ca30]


def frames(out,model):
    if len(model['body'])!=546:
        return read_frames(out.parent,dict(model,kind=out.name))
    body = bytes.fromhex(model['body'])
    found = []
    for p in (out/'objects').glob('*.o'):
        if body not in p.read_bytes():
            continue
        with p.open('rb') as stream:
            elf = ELFFile(stream)
            tab = elf.get_section_by_name('.symtab')
            eh = elf.get_section_by_name('.eh_frame').data()
            for s in tab.iter_symbols():
                if s['st_info']['type']!='STT_FUNC' or s['st_size']!=273:
                    continue
                if elf.get_section(s['st_shndx']).data()!=body:
                    continue
                assert s['st_value']==0 and 'visit_bytes' in s.name
                for r in elf.get_section_by_name('.rela.eh_frame').iter_relocations():
                    if tab.get_symbol(r['r_info_sym'])['st_shndx']!=s['st_shndx']:
                        continue
                    assert r['r_info_type']==2 and r['r_addend']==0
                    pc = r['r_offset']
                    c = pc-4-struct.unpack_from('<I',eh,pc-4)[0]
                    found.append((eh[c:c+24],eh[pc-8:pc+12],b''))
    result, = found
    return result


def placed_frame(data,r,parts,slot):
    c,f,ls = parts
    cie,fde = bytearray(c),bytearray(f)
    if ls:
        assert len(c)==32 and len(f)==84 and len(ls) in (36,164)
        assert c[19:23]==f[17:21]==bytes(4)
        struct.pack_into('<i',cie,19,slot-r['cie']-19)
        struct.pack_into('<i',fde,17,r['lsda']-r['fde']-17)
        assert v.va_bytes(data,r['lsda'],len(ls))==ls
    else:
        assert r['lsda'] is None and len(f)==20 and len(c)==24
    assert f[8:12]==bytes(4)
    struct.pack_into('<Ii',fde,4,r['fde']+4-r['cie'],r['start']-r['fde']-8)
    assert peer['frame'](data,r,'cie')==cie and peer['frame'](data,r,'fde')==fde
    return dict(target=r,cie=cie.hex(),fde=fde.hex(),lsda=ls.hex())


def middle_drop(im,models):
    # Candidate search only. Never write a helper instruction or claim a match.
    z = models[102]
    code = bytes.fromhex(z['body'])
    assert len(code)==82 and 'Result<at_1afe870::SubAccount' in z['role']
    skip = {f['offset']+j for f in z['fields'] for j in range(4)}
    hits = []
    for a,e in sorted(im.fdes.items()):
        if e-a!=82 or group(a)!=1:
            continue
        body = im.read(a,82,'.text')
        if [i for i,b in enumerate(body) if b!=code[i] and i not in skip]!=[38,39]:
            continue
        md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
        i, = md.disasm(body[37:41],a+37)
        if i.mnemonic=='add' and i.op_str=='rdi, 0x10':
            hits.append(a)
    assert len(hits)==3
    # The foundation packet independently compiled the pointer-argument
    # variant with a tuple payload. All three sites match its object.
    other = BASE.parent/'RE-002-node115-hashbrown-rmp-collections'
    doc = json.loads((other/'records.json').read_bytes())
    bodies = (other/'bodies.bin').read_bytes()
    assert doc['target_sha256']==v.TARGET_SHA256 and doc['bodies_sha256']==v.sha(bodies)
    for a in hits:
        r, = [w for w in doc['records'] if w['start']==a]
        i = r['source_offset']
        candidate = bodies[i:i+82]
        target = im.read(a,82,'.text')
        assert r['bytes']==82 and r['source_body_sha256']==v.sha(candidate)
        assert r['target_body_sha256']==v.sha(target)
        assert v.bp.compare(candidate,target,r['relocations'])['relocation_qualified']
    return hits


def group(a):
    return 0 if a < 0x2a00000 else 1 if a < 0x46f0000 else 2


def key(f):
    k = json.dumps({n:t for n,t in f.items() if n != 'offset'},sort_keys=True)
    return k


def references(im,records,models):
    pool = defaultdict(lambda:defaultdict(list))
    names = defaultdict(list)
    for a,r in sorted(records.items()):
        m = models[r['model']]
        names[m['role']].append(a)
        if a in CASES:
            continue
        code = im.read(a,r['end']-a,'.text')
        assert v.sha(code) == r['sha256']
        for f in m['fields']:
            if '>::any_inner::<' not in m['role'] or r['end']-a < 4000:
                if 'U8Deserializer' not in f.get('role','') and f.get('location')!=['serde_core/src/de/value.rs',1096,17]:
                    continue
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
    drops = middle_drop(im,models)
    proofs = {}
    for a,callers in CASES.items():
        m = models[records[a]['model']]
        assert not any(im.read(a,len(bytes.fromhex(m['body'])),'.text'))
        refs = []
        for c in callers:
            body = im.read(c,im.fdes[c]-c,'.text')
            refs += [(c,i.address,i.mnemonic) for i in md.disasm(body,c)
                     if i.mnemonic in ('call','jmp') and i.op_str==hex(a)]
        assert len(refs)==len(callers) and {r[0] for r in refs}==set(callers)
        fields = m['fields']
        area = group(a)
        anchor,slot,candidates = None,None,[]
        if callers or len(fields)>1:
            anchor, = {dest for f in fields if 'words' in f and 'Expected' in str(f)
                       for dest in pool[area,key(f)]}
            unique = [f['words'] for f in fields if 'words' in f and not pool[area,key(f)]]
            assert unique and all(w==unique[0] for w in unique)
            words = unique[0]
            (slot,y),candidates = descriptor(words,anchor)
        choices,alternatives = [],[]
        for f in fields:
            off = f['offset']
            other = pool[area,key(f)]
            if other:
                dest, = other
                via = ['peer',other[dest][0]]
            elif 'table' in f:
                t = f['table']
                dest, = [x for x in starts[a+t[0]]
                         if im.read(x,len(t)*4,'.rodata')==struct.pack('<%di'%len(t),*(a+z-x for z in t))]
                via = ['table',len(t)]
            elif 'role' in f:
                targets = names[f['role']]
                if 'StringVisitor' in f['role']:
                    caller = STRING[area]
                    instructions = md.disasm(im.read(caller,im.fdes[caller]-caller,'.text'),caller)
                    call, = [i for i in instructions if i.address==caller+109 and i.mnemonic=='call']
                    dest = int(call.op_str,16)
                    assert dest in targets
                    via = ['bridge',caller+109]
                elif 'drop_in_place::<Result<at_1afe870' in f['role']:
                    assert len(targets)==2
                    if area==1:
                        dest,via = drops[0],['inferred',drops]
                        alternatives.extend((off,alt) for alt in drops[1:])
                    else:
                        dest,via = targets[area//2],['drop',targets]
                elif f['kind']==9:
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
                assert word==b'sub_account_user'
                dest, = [x for x in literals(word) if im.read(x-1,1,'.rodata')!=b'(']
                via = ['alias',literals(word)]
                assert im.read(dest,len(word),'.rodata')==word
            if via[0] in ('GOT','rank','bridge','drop'):
                start = via[1] if via[0]=='GOT' else dest
                r = records[start]
                if start in CASES:
                    via[0]='internal'
                else:
                    assert im.fdes[start]==r['end']
                    assert v.sha(im.read(start,r['end']-start,'.text'))==r['sha256']
            choices.append([off,dest,*via])
        assert len(alternatives)==(6 if a==0x307c910 else 0)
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
    for off,alt in proof['alternatives']:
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
        parts = frames(d,model)
        assert parts==frames(e,model)
        unw = placed_frame(data,fs[a],parts,slot)
        code,before = compare(data,fs,a,model,proof)
        n = len(code)
        old, = [w for w in registry if w['target']=='node115' and w['start']<a+n and w['end']>a]
        if old.get('placement_evidence')==PACKET+'/records.json':
            old = old['prior_candidate']
        assert old['component']=='vaults' and old['id']==f'elf-rmp-action-readers-{a:x}'
        assert old['target_body_sha256']==v.sha(code)==r['sha256']
        assert (old['start'],old['end'])==(a,a+n)
        s = old['source']
        body = bytes.fromhex(model['body'])
        assert v.sha(body)==s['body_sha256'] and body==Path(s['path']).read_bytes()[s['offset']:s['offset']+n]
        source = dict(path=PACKET+'/placed.bin',encoding='binary',offset=len(placed),length=n,body_sha256=v.sha(code))
        w = dict(old,source=source,placement_evidence=PACKET+'/records.json',prior_candidate=old,
                 boundary_basis='Complete .text FDE and MessagePack reader STT_FUNC, nine erased functions, visitor and unwind replay')
        del w['relocations']
        windows.append(w)
        rows.append(dict(start=a,end=a+n,model=r['model'],prediction=proof,unwind=unw,
                         object_sha256=v.sha(body),placed_sha256=v.sha(code),before=before,offset=len(placed)))
        print(hex(a),n,before['raw_equal_bytes'],len(model['fields']),Counter(x[2] for x in proof['choices']),v.sha(code))
        placed += code
    for r in rows:
        for off,dest,via,_ in r['prediction']['choices']:
            if via!='internal':
                continue
            pc = r['start']+off-1
            assert v.va_bytes(data,pc,1)==b"\xe8"
            assert pc+5+struct.unpack('<i',v.va_bytes(data,pc+1,4))[0]==dest
    print('totals',sum(r['before']['raw_equal_bytes'] for r in rows),len(placed))
    print('CIE, FDE and LSDA exact. Rejected shifts and wrong displacements. Rejected six alternative drop calls. Unique placed matches.')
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
